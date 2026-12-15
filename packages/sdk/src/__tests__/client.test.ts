import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import {
  isStewardBroadcastOutcomeUnknown,
  isStewardMfaRequiredError,
  type SignTransactionInput,
  type SignUserOperationInput,
  StewardApiError,
  StewardClient,
  type StewardClientConfig,
} from "../client";
import type {
  BridgeBuildResult as RootBridgeBuildResult,
  BridgeHandoff as RootBridgeHandoff,
  DigitalAssetAccount as RootDigitalAssetAccount,
  DigitalAssetAccountAggregation as RootDigitalAssetAccountAggregation,
  DigitalAssetAccountMutationInput as RootDigitalAssetAccountMutationInput,
  LinkedAccountTransferFailureEvidence as RootLinkedAccountTransferFailureEvidence,
  PlatformLinkAccountResult as RootPlatformLinkAccountResult,
  PlatformTenantInvitationCreateResult as RootPlatformTenantInvitationCreateResult,
  PlatformTenantUser as RootPlatformTenantUser,
  PlatformUserCreateResult as RootPlatformUserCreateResult,
  PlatformUserIdentity as RootPlatformUserIdentity,
  PlatformUserLookupResult as RootPlatformUserLookupResult,
  PlatformWalletExternalIdConnectOrCreateResult as RootPlatformWalletExternalIdConnectOrCreateResult,
  PregeneratedUserWalletClaimResult as RootPregeneratedUserWalletClaimResult,
  PregeneratedUserWalletClaimTokenRotateResult as RootPregeneratedUserWalletClaimTokenRotateResult,
  PregeneratedUserWalletCreateResult as RootPregeneratedUserWalletCreateResult,
  PregeneratedUserWalletInventoryResult as RootPregeneratedUserWalletInventoryResult,
  PregeneratedUserWalletStatus as RootPregeneratedUserWalletStatus,
  TenantAdminUser as RootTenantAdminUser,
  TenantAdminUserEventsResult as RootTenantAdminUserEventsResult,
  TenantAdminUserSearchResult as RootTenantAdminUserSearchResult,
  UserWalletSigner as RootUserWalletSigner,
  UserWalletSignerCreateResult as RootUserWalletSignerCreateResult,
} from "../index";
import type { PolicyRule } from "../types";

// ─── Fetch Mocking Helpers ────────────────────────────────────────────────

type FetchFn = typeof fetch;

let originalFetch: FetchFn;

interface CapturedRequest {
  url: string;
  method: string;
  headers: Record<string, string>;
  rawBody: string | undefined;
  body: unknown;
  redirect: RequestRedirect | undefined;
}

let lastCapture: CapturedRequest | null = null;

function installMockFetch(responseBody: object, status = 200): void {
  global.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : (input as Request).url;
    const headers: Record<string, string> = {};
    if (init?.headers) {
      const h = new Headers(init.headers);
      h.forEach((v, k) => {
        headers[k] = v;
      });
    }
    lastCapture = {
      url,
      method: (init?.method ?? "GET").toUpperCase(),
      headers,
      rawBody: init?.body as string | undefined,
      body: init?.body ? JSON.parse(init.body as string) : undefined,
      redirect: init?.redirect,
    };
    return new Response(JSON.stringify(responseBody), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  };
}

function installTextMockFetch(responseBody: string, status = 200): void {
  global.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : (input as Request).url;
    const headers: Record<string, string> = {};
    if (init?.headers) {
      const h = new Headers(init.headers);
      h.forEach((v, k) => {
        headers[k] = v;
      });
    }
    lastCapture = {
      url,
      method: (init?.method ?? "GET").toUpperCase(),
      headers,
      rawBody: init?.body as string | undefined,
      body: init?.body ? JSON.parse(init.body as string) : undefined,
      redirect: init?.redirect,
    };
    return new Response(responseBody, {
      status,
      headers: { "Content-Type": "text/csv" },
    });
  };
}

function installNetworkErrorFetch(): void {
  global.fetch = async () => {
    throw new Error("Network error: connection refused");
  };
}

function installBadJsonFetch(status = 200): void {
  global.fetch = async () =>
    new Response("this is not json", {
      status,
      headers: { "Content-Type": "text/plain" },
    });
}

beforeEach(() => {
  originalFetch = global.fetch;
  lastCapture = null;
});

afterEach(() => {
  global.fetch = originalFetch;
  delete (globalThis as unknown as { window?: unknown }).window;
  delete (globalThis as unknown as { document?: unknown }).document;
});

// ─── Helper factories ─────────────────────────────────────────────────────

function makeClient(overrides: Partial<StewardClientConfig> = {}): StewardClient {
  return new StewardClient({
    baseUrl: "https://api.steward.example",
    ...overrides,
  });
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function hmacSha256Hex(secret: string, canonical: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(canonical));
  return [...new Uint8Array(signature)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function expectedServerSignature(capture: CapturedRequest, secret: string): Promise<string> {
  const url = new URL(capture.url);
  const headers = capture.headers;
  const canonical = [
    "steward-request-signature-v1",
    capture.method,
    `${url.pathname}${url.search}`,
    headers["x-steward-tenant"] ?? "",
    await sha256Hex(headers.authorization ?? ""),
    await sha256Hex(headers["x-steward-key"] ?? ""),
    await sha256Hex(headers["x-steward-platform-key"] ?? ""),
    await sha256Hex(headers["x-steward-signer-id"] ?? ""),
    await sha256Hex(headers["x-steward-signer-secret"] ?? ""),
    await sha256Hex(headers["x-steward-key-quorum-id"] ?? ""),
    await sha256Hex(headers["x-steward-key-quorum-credentials"] ?? ""),
    headers["x-steward-request-timestamp"] ?? "",
    headers["x-steward-request-expires-at"] ?? "",
    headers["idempotency-key"] ?? "",
    await sha256Hex(capture.rawBody ?? ""),
  ].join("\n");
  return `v1=${await hmacSha256Hex(secret, canonical)}`;
}

const mockAgent = {
  id: "agent-1",
  tenantId: "tenant-1",
  name: "Test Agent",
  walletAddress: "0xabcdef0123456789abcdef0123456789abcdef01",
  createdAt: new Date("2024-01-01T00:00:00Z").toISOString(),
};

const mockPolicy: PolicyRule = {
  id: "rule-1",
  type: "spending-limit",
  enabled: true,
  config: { maxPerTx: "1000000000000000000" },
};

describe("root SDK parity exports", () => {
  it("exports platform admin and pregenerated wallet result types from the public entrypoint", () => {
    type PublicParityTypes =
      | RootPlatformLinkAccountResult
      | RootLinkedAccountTransferFailureEvidence
      | RootPlatformTenantInvitationCreateResult
      | RootPlatformTenantUser
      | RootPlatformUserIdentity
      | RootPlatformUserLookupResult
      | RootPregeneratedUserWalletClaimResult
      | RootPregeneratedUserWalletClaimTokenRotateResult
      | RootPregeneratedUserWalletCreateResult
      | RootPregeneratedUserWalletInventoryResult
      | RootPregeneratedUserWalletStatus
      | RootTenantAdminUser
      | RootTenantAdminUserEventsResult
      | RootTenantAdminUserSearchResult
      | RootUserWalletSigner
      | RootUserWalletSignerCreateResult;

    const exported = true satisfies boolean;
    expect(exported).toBe(true);
    void (null as PublicParityTypes | null);
  });

  it("exports bridge handoff contracts", () => {
    const handoff: RootBridgeHandoff = {
      kind: "external-handoff",
      category: "bridge",
      provider: "wxmr",
      quoteId: "quote-1",
      direction: "monero-to-solana",
      url: "https://wxmr.io/",
      fromChainId: 301,
      toChainId: 101,
      amountIn: "100000000000",
      estimatedUsd: 25,
      recipient: "11111111111111111111111111111111",
      expiresAt: Date.now() + 60_000,
      feeBps: 0,
      feeScope: "not-applicable",
      feeObservedAt: Date.now(),
      notices: [],
    };
    const buildResult: RootBridgeBuildResult = handoff;

    expect(buildResult.kind).toBe("external-handoff");
  });
});

// ─── Construction Tests ───────────────────────────────────────────────────

describe("StewardClient construction", () => {
  it("creates a client with minimal config (baseUrl only)", () => {
    const client = new StewardClient({ baseUrl: "https://api.example.com" });
    expect(client).toBeInstanceOf(StewardClient);
  });

  it("strips trailing slash from baseUrl", async () => {
    installMockFetch({ ok: true, data: [mockAgent] });
    const client = new StewardClient({ baseUrl: "https://api.example.com///" });
    await client.listAgents();
    expect(lastCapture?.url).not.toContain("///agents");
    expect(new URL(lastCapture!.url).pathname).toBe("/agents");
  });

  it("creates a client with all config options", () => {
    const client = new StewardClient({
      baseUrl: "https://api.example.com",
      apiKey: "test-api-key",
      platformKey: "test-platform-key",
      bearerToken: "test-bearer-token",
      tenantId: "test-tenant",
      requestTimeoutMs: 10_000,
      maxResponseBodyBytes: 1024 * 1024,
    });
    expect(client).toBeInstanceOf(StewardClient);
  });

  it("rejects request limits that are unbounded or invalid", () => {
    for (const requestTimeoutMs of [0, -1, 1.5, 300_001, Number.POSITIVE_INFINITY]) {
      expect(
        () => new StewardClient({ baseUrl: "https://api.example.com", requestTimeoutMs }),
      ).toThrow(/requestTimeoutMs must be a positive integer/);
    }
    for (const maxResponseBodyBytes of [0, -1, 1.5, 16 * 1024 * 1024 + 1]) {
      expect(
        () => new StewardClient({ baseUrl: "https://api.example.com", maxResponseBodyBytes }),
      ).toThrow(/maxResponseBodyBytes must be a positive integer/);
    }
  });

  it("creates a client with apiKey only", () => {
    const client = new StewardClient({
      baseUrl: "https://api.example.com",
      apiKey: "my-api-key",
    });
    expect(client).toBeInstanceOf(StewardClient);
  });

  it("rejects server-grade secrets in browser runtimes by default", () => {
    (globalThis as unknown as { window: unknown }).window = {};
    (globalThis as unknown as { document: unknown }).document = {};

    expect(
      () =>
        new StewardClient({
          baseUrl: "https://api.example.com",
          appId: "tenant/web-prod",
          appSecret: "stw_app_secret",
        }),
    ).toThrow(/must not be used in browser runtimes/);
  });

  it("allows browser bearer tokens without enabling unsafe secrets", () => {
    (globalThis as unknown as { window: unknown }).window = {};
    (globalThis as unknown as { document: unknown }).document = {};

    const client = new StewardClient({
      baseUrl: "https://api.example.com",
      bearerToken: "short-lived-token",
    });

    expect(client).toBeInstanceOf(StewardClient);
  });

  it("allows explicit audited browser secret usage", () => {
    (globalThis as unknown as { window: unknown }).window = {};
    (globalThis as unknown as { document: unknown }).document = {};

    const client = new StewardClient({
      baseUrl: "https://api.example.com",
      apiKey: "my-api-key",
      allowUnsafeBrowserSecrets: true,
    });

    expect(client).toBeInstanceOf(StewardClient);
  });
});

describe("StewardClient adapter helpers", () => {
  it("discovers adapters and wraps swap plus earn routes", async () => {
    installMockFetch({
      ok: true,
      data: {
        adapters: {
          swap: { provider: "mock", enabled: true },
          earn: { provider: "mock", enabled: true },
        },
      },
    });
    const client = makeClient({ apiKey: "tenant-key", tenantId: "tenant-1" });

    const adapters = await client.listAdapters();
    expect(adapters).toHaveProperty("swap");
    expect(adapters).toHaveProperty("earn");
    expect(lastCapture?.url).toBe("https://api.steward.example/adapters");

    const fromToken = { address: "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", symbol: "USDC" };
    const toToken = { address: "0x4200000000000000000000000000000000000006", symbol: "WETH" };
    const swapQuote = {
      provider: "mock",
      quoteId: "swap-quote-1",
      fromToken,
      toToken,
      amountIn: "1000000",
      amountOut: "500000000000000000",
      minAmountOut: "490000000000000000",
      chainId: 8453,
    };
    installMockFetch({ ok: true, data: { quote: swapQuote } });
    const quoted = await client.getSwapQuote({
      agentId: "agent-1",
      fromToken,
      toToken,
      amount: "1000000",
      chainId: 8453,
      estimatedUsd: 1,
    });
    expect(quoted.quoteId).toBe("swap-quote-1");
    expect(lastCapture?.url).toBe("https://api.steward.example/adapters/swap/quote");
    expect(lastCapture?.body).toMatchObject({ agentId: "agent-1", amount: "1000000" });

    const unsignedIntent = {
      signed: false,
      kind: "evm-tx",
      chainId: 8453,
      to: toToken.address,
      value: "0",
      owner: "0x1111111111111111111111111111111111111111",
      category: "swap",
      provider: "mock",
    };
    installMockFetch({ ok: true, data: { unsignedIntent } });
    const builtSwap = await client.buildSwapIntent({
      agentId: "agent-1",
      quote: swapQuote,
      estimatedUsd: 1,
    });
    expect(builtSwap.signed).toBe(false);
    expect(builtSwap.category).toBe("swap");
    expect(lastCapture?.url).toBe("https://api.steward.example/adapters/swap/build");

    const vault = { id: "vault-1", provider: "mock", chainId: 8453, asset: fromToken };
    installMockFetch({ ok: true, data: { vaults: [vault] } });
    const vaults = await client.listEarnVaults(8453);
    expect(vaults).toEqual([vault]);
    expect(lastCapture?.url).toBe("https://api.steward.example/adapters/earn/vaults?chainId=8453");

    const position = {
      vault: "vault-1",
      owner: "0x1111111111111111111111111111111111111111",
      assets: "100",
      shares: "100",
    };
    installMockFetch({ ok: true, data: { position } });
    const readPosition = await client.getEarnPosition("vault-1", position.owner);
    expect(readPosition.assets).toBe("100");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/adapters/earn/vaults/vault-1/position?owner=0x1111111111111111111111111111111111111111",
    );

    installMockFetch({
      ok: true,
      data: { unsignedIntent: { ...unsignedIntent, category: "earn" } },
    });
    const deposit = await client.buildEarnDepositIntent({
      agentId: "agent-1",
      vault: "vault-1",
      assets: "100",
      estimatedUsd: 1,
    });
    expect(deposit.category).toBe("earn");
    expect(lastCapture?.url).toBe("https://api.steward.example/adapters/earn/deposit");
    expect(lastCapture?.body).toMatchObject({ vault: "vault-1", assets: "100" });

    installMockFetch({
      ok: true,
      data: { unsignedIntent: { ...unsignedIntent, category: "earn" } },
    });
    const withdraw = await client.buildEarnWithdrawIntent({
      agentId: "agent-1",
      vault: "vault-1",
      shares: "25",
      estimatedUsd: 1,
    });
    expect(withdraw.category).toBe("earn");
    expect(lastCapture?.url).toBe("https://api.steward.example/adapters/earn/withdraw");
    expect(lastCapture?.body).toMatchObject({ vault: "vault-1", shares: "25" });
  });

  it("requests bridge quotes and builds unsigned bridge intents", async () => {
    const quote = {
      provider: "mock",
      quoteId: "quote-1",
      fromChainId: 8453,
      toChainId: 42161,
      fromToken: { address: "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48" },
      toToken: { address: "0x4200000000000000000000000000000000000006" },
      amountIn: "1000000",
      amountOut: "998000",
      minAmountOut: "997000",
      feeAmount: "2000",
      recipient: "0x1111111111111111111111111111111111111111",
      route: [{ bridge: "mock-bridge", fromChainId: 8453, toChainId: 42161 }],
      slippageBps: 50,
      expiresAt: Date.now() + 60_000,
    };
    installMockFetch({ ok: true, data: { quote } });
    const client = makeClient({ bearerToken: "user-token", tenantId: "tenant-1" });

    const result = await client.getBridgeQuote({
      agentId: "agent-1",
      fromChainId: 8453,
      toChainId: 42161,
      fromToken: quote.fromToken,
      toToken: quote.toToken,
      amount: "1000000",
      recipient: quote.recipient,
    });

    expect(result.quoteId).toBe("quote-1");
    expect(lastCapture?.url).toBe("https://api.steward.example/adapters/bridge/quote");
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.body).toMatchObject({ agentId: "agent-1", toChainId: 42161 });

    const unsignedIntent = {
      signed: false,
      kind: "evm-tx",
      chainId: 8453,
      to: quote.fromToken.address,
      value: "0",
      owner: quote.recipient,
      category: "bridge",
      provider: "mock",
      metadata: { quoteId: quote.quoteId, toChainId: quote.toChainId },
    };
    installMockFetch({ ok: true, data: { unsignedIntent } });
    const built = await client.buildBridgeIntent({
      agentId: "agent-1",
      quote,
      owner: quote.recipient,
      estimatedUsd: 10,
    });
    expect(built.signed).toBe(false);
    expect(built.category).toBe("bridge");
    expect(lastCapture?.url).toBe("https://api.steward.example/adapters/bridge/build");
    expect(lastCapture?.body).toMatchObject({ agentId: "agent-1", estimatedUsd: 10 });
  });

  it("returns external bridge handoffs as a distinct non-transaction build result", async () => {
    const quote = {
      provider: "wxmr",
      quoteId: "wxmr-quote-1",
      fromChainId: 101,
      toChainId: 301,
      fromToken: { address: "WXMRyRZhsa19ety5erZhHg4N3xj3EVN92u94422teJp" },
      toToken: { address: "native" },
      amountIn: "1000000000000",
      amountOut: "999000000000",
      minAmountOut: "0",
      feeAmount: "1000000000",
      recipient:
        "45AmZ2FRjuqZts5NGzb7ZXSNRuwS9MUqEeakpyEeSHsB5mywLwBzzq2cTsbJzTVUuLSHxtbfgKyZJVBqPffpP8fm79sjAcK",
      route: [{ bridge: "wxmr", fromChainId: 101, toChainId: 301 }],
      slippageBps: 0,
      expiresAt: Date.now() + 60_000,
      direction: "solana-to-monero",
      executionMode: "external-handoff" as const,
      handoffUrl: "https://wxmr.io/",
    };
    const handoff = {
      kind: "external-handoff" as const,
      category: "bridge" as const,
      provider: "wxmr",
      quoteId: quote.quoteId,
      direction: quote.direction,
      url: "https://wxmr.io/",
      fromChainId: quote.fromChainId,
      toChainId: quote.toChainId,
      amountIn: quote.amountIn,
      estimatedUsd: 325.5,
      recipient: quote.recipient,
      recipientSensitive: true,
      expiresAt: quote.expiresAt,
      feeBps: 10,
      feeScope: "owner-observed" as const,
      feeObservedSlot: 123_456,
      feeObservedAt: Date.now(),
      notices: ["Complete this bridge interactively at wxmr.io."],
    };
    installMockFetch({ ok: true, data: { handoff } });
    const client = makeClient({ bearerToken: "user-token", tenantId: "tenant-1" });

    const built = await client.buildBridgeIntent({
      agentId: "agent-1",
      quote,
      owner: "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgpat",
      // The API must ignore this if it understates its trusted server valuation.
      estimatedUsd: 1,
    });

    expect(built.kind).toBe("external-handoff");
    if (built.kind !== "external-handoff") throw new Error("expected external handoff");
    expect(built).toEqual(handoff);
    expect(built.url).toBe("https://wxmr.io/");
    expect(built.recipientSensitive).toBe(true);
    expect(lastCapture?.url).toBe("https://api.steward.example/adapters/bridge/build");
    expect(lastCapture?.body).toMatchObject({ agentId: "agent-1", estimatedUsd: 1 });
  });

  it("fails closed when a bridge build response contains neither an intent nor a handoff", async () => {
    installMockFetch({ ok: true, data: {} });
    const client = makeClient({ bearerToken: "user-token", tenantId: "tenant-1" });

    await expect(
      client.buildBridgeIntent({
        agentId: "agent-1",
        quote: {
          provider: "wxmr",
          quoteId: "wxmr-quote-empty",
          fromChainId: 101,
          toChainId: 301,
          fromToken: { address: "WXMRyRZhsa19ety5erZhHg4N3xj3EVN92u94422teJp" },
          toToken: { address: "native" },
          amountIn: "1",
          amountOut: "1",
          minAmountOut: "1",
          feeAmount: "0",
          recipient:
            "45AmZ2FRjuqZts5NGzb7ZXSNRuwS9MUqEeakpyEeSHsB5mywLwBzzq2cTsbJzTVUuLSHxtbfgKyZJVBqPffpP8fm79sjAcK",
          route: [{ bridge: "wxmr", fromChainId: 101, toChainId: 301 }],
          slippageBps: 0,
          expiresAt: Date.now() + 60_000,
        },
        owner: "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgpat",
      }),
    ).rejects.toMatchObject({
      name: "StewardApiError",
      message: "Bridge adapter returned no build result",
      status: 502,
    });
  });

  it("wraps Spark BTC and Lightning adapter routes", async () => {
    const wallet = {
      id: "spark_wallet_1",
      provider: "mock",
      userId: "user-1",
      network: "testnet",
      status: "created",
      sparkAddress: "spk_testnet_wallet_1",
      identityPublicKey: "spk_identity_wallet_1",
      createdAt: Date.now(),
    };
    installMockFetch({ ok: true, data: { wallet } });
    const client = makeClient({ apiKey: "tenant-key", tenantId: "tenant-1" });

    const created = await client.createSparkWallet({
      userId: "user-1",
      network: "testnet",
      label: "primary",
    });
    expect(created.id).toBe("spark_wallet_1");
    expect(lastCapture?.url).toBe("https://api.steward.example/adapters/spark/wallets");
    expect(lastCapture?.body).toMatchObject({ userId: "user-1", network: "testnet" });

    installMockFetch({ ok: true, data: { wallet } });
    const readWallet = await client.getSparkWallet(wallet.id);
    expect(readWallet.sparkAddress).toBe(wallet.sparkAddress);
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/adapters/spark/wallets/spark_wallet_1",
    );

    const balance = {
      walletId: wallet.id,
      provider: "mock",
      network: "testnet",
      btcSats: "0",
      lightningSats: "0",
      sparkTokenBalances: [],
      updatedAt: Date.now(),
    };
    installMockFetch({ ok: true, data: { balance } });
    const readBalance = await client.getSparkBalance(wallet.id);
    expect(readBalance.btcSats).toBe("0");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/adapters/spark/wallets/spark_wallet_1/balance",
    );

    const quote = {
      id: "spark_deposit_1",
      provider: "mock",
      walletId: wallet.id,
      network: "testnet",
      depositAddress: "tb1qmockdeposit",
      amountSats: "1000",
      status: "created",
      expiresAt: Date.now() + 60_000,
      createdAt: Date.now(),
    };
    installMockFetch({ ok: true, data: { quote } });
    const deposit = await client.createSparkStaticBtcDepositQuote({
      walletId: wallet.id,
      amountSats: "1000",
    });
    expect(deposit.depositAddress).toBe("tb1qmockdeposit");
    expect(lastCapture?.url).toBe("https://api.steward.example/adapters/spark/static-btc-deposits");

    const invoice = {
      id: "spark_ln_invoice_1",
      provider: "mock",
      walletId: wallet.id,
      amountSats: "2500",
      memo: "coffee",
      paymentRequest: "lntb2500n1mockinvoice",
      status: "created",
      createdAt: Date.now(),
      expiresAt: Date.now() + 60_000,
    };
    installMockFetch({ ok: true, data: { invoice } });
    const createdInvoice = await client.createSparkLightningInvoice({
      walletId: wallet.id,
      amountSats: "2500",
      memo: "coffee",
    });
    expect(createdInvoice.paymentRequest).toBe("lntb2500n1mockinvoice");
    expect(lastCapture?.url).toBe("https://api.steward.example/adapters/spark/lightning/invoices");

    const unsignedIntent = {
      signed: false,
      kind: "abstract-intent",
      chainId: 0,
      to: "spk_testnet_recipient_123456",
      value: "1000",
      owner: "agent-1",
      category: "spark",
      provider: "mock",
      metadata: { operation: "spark.transfer", walletId: wallet.id },
    };
    installMockFetch({ ok: true, data: { unsignedIntent } });
    const transfer = await client.buildSparkTransferIntent({
      agentId: "agent-1",
      walletId: wallet.id,
      recipient: "spk_testnet_recipient_123456",
      amountSats: "1000",
      estimatedUsd: 5,
    });
    expect(transfer.signed).toBe(false);
    expect(transfer.category).toBe("spark");
    expect(lastCapture?.url).toBe("https://api.steward.example/adapters/spark/transfers");

    installMockFetch(
      { ok: false, error: "Spark identity-key signing is not available in the mock adapter." },
      501,
    );
    await expect(
      client.requestSparkIdentitySignature({ walletId: wallet.id, payload: "0xdeadbeef" }),
    ).rejects.toMatchObject({ status: 501 });
    expect(lastCapture?.url).toBe("https://api.steward.example/adapters/spark/identity/sign");
  });

  it("creates exchange embed sessions and revokes linked exchange accounts", async () => {
    const session = {
      id: "exchange_1",
      provider: "mock",
      userId: "user-1",
      tenantId: "tenant-1",
      status: "created",
      url: "https://mock.exchange.local/embed/exchange_1",
      scopes: ["account:read"],
      createdAt: 1,
      expiresAt: 2,
    };
    installMockFetch({ ok: true, data: { session } });
    const client = makeClient({ bearerToken: "user-token", tenantId: "tenant-1" });

    const created = await client.createExchangeEmbedSession({
      userId: "user-1",
      provider: "kraken",
      returnUrl: "https://app.example.com/callback",
      scopes: ["account:read"],
    });
    expect(created.id).toBe("exchange_1");
    expect(lastCapture?.url).toBe("https://api.steward.example/adapters/exchange/sessions");
    expect(lastCapture?.body).toMatchObject({ provider: "kraken", userId: "user-1" });

    const account = {
      id: "exchange_link_1",
      provider: "mock",
      userId: "user-1",
      externalAccountId: "external-1",
      status: "revoked",
      createdAt: 1,
    };
    installMockFetch({ ok: true, data: { account } });
    const revoked = await client.revokeExchangeAccount("exchange_link_1");
    expect(revoked.status).toBe("revoked");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/adapters/exchange/accounts/exchange_link_1",
    );
    expect(lastCapture?.method).toBe("DELETE");
  });
});

describe("StewardClient webhooks", () => {
  it("lists webhook deliveries with pagination and retries delivery ids", async () => {
    installMockFetch({
      ok: true,
      data: [
        {
          id: "delivery-1",
          eventType: "user.created",
          status: "failed",
          attempts: 2,
          maxAttempts: 6,
          nextRetryAt: "2026-05-28T12:00:00.000Z",
          hasError: true,
          createdAt: "2026-05-28T11:00:00.000Z",
          deliveredAt: null,
        },
      ],
    });
    const deliveries = await makeClient().getWebhookDeliveries("webhook-1", {
      limit: 25,
      offset: 50,
      status: "failed",
      eventType: "user.created",
      hasError: true,
    });
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/webhooks/webhook-1/deliveries?limit=25&offset=50&status=failed&eventType=user.created&hasError=true",
    );
    expect(deliveries[0].eventType).toBe("user.created");
    expect(deliveries[0].hasError).toBe(true);

    installTextMockFetch('id,eventType\n"delivery-1","user.created"\n');
    const csv = await makeClient().exportWebhookDeliveriesCsv("webhook-1", {
      limit: 1000,
      status: "failed",
      eventType: "user.created",
      hasError: true,
    });
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/webhooks/webhook-1/deliveries/export?limit=1000&status=failed&eventType=user.created&hasError=true",
    );
    expect(lastCapture?.headers.accept).toBe("text/csv");
    expect(csv).toContain("delivery-1");

    installMockFetch({
      ok: true,
      data: {
        id: "delivery-1",
        eventType: "user.created",
        status: "pending",
        attempts: 2,
        maxAttempts: 6,
        nextRetryAt: "2026-05-28T12:05:00.000Z",
        hasError: false,
        createdAt: "2026-05-28T11:00:00.000Z",
        deliveredAt: null,
      },
    });
    const retried = await makeClient().retryDelivery("delivery-1");
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/webhooks/deliveries/delivery-1/retry",
    );
    expect(retried.status).toBe("pending");

    installMockFetch({
      ok: true,
      data: {
        id: "delivery-replay",
        eventType: "user.created",
        replayedFromDeliveryId: "delivery-1",
        status: "delivered",
        attempts: 1,
        maxAttempts: 6,
        nextRetryAt: null,
        hasError: false,
        createdAt: "2026-05-28T11:04:00.000Z",
        deliveredAt: "2026-05-28T11:04:01.000Z",
      },
    });
    const replayed = await makeClient().replayDelivery("delivery-1");
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/webhooks/deliveries/delivery-1/replay",
    );
    expect(replayed.id).toBe("delivery-replay");
    expect(replayed.replayedFromDeliveryId).toBe("delivery-1");

    installMockFetch({
      ok: true,
      data: {
        id: "delivery-test",
        eventType: "webhook.test",
        status: "delivered",
        attempts: 1,
        maxAttempts: 1,
        nextRetryAt: null,
        hasError: false,
        createdAt: "2026-05-28T11:05:00.000Z",
        deliveredAt: "2026-05-28T11:05:01.000Z",
      },
    });
    const tested = await makeClient().testWebhook("webhook-1");
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/webhooks/webhook-1/test");
    expect(tested.eventType).toBe("webhook.test");
    expect(tested.maxAttempts).toBe(1);
  });
});

// ─── Header Tests ─────────────────────────────────────────────────────────

describe("Request headers", () => {
  it("always sends Content-Type: application/json", async () => {
    installMockFetch({ ok: true, data: [mockAgent] });
    await makeClient().listAgents();
    expect(lastCapture?.headers["content-type"]).toBe("application/json");
  });

  it("always sends Accept: application/json", async () => {
    installMockFetch({ ok: true, data: [mockAgent] });
    await makeClient().listAgents();
    expect(lastCapture?.headers.accept).toBe("application/json");
  });

  it("sends X-Steward-Key header when apiKey is set", async () => {
    installMockFetch({ ok: true, data: [mockAgent] });
    const client = makeClient({ apiKey: "my-secret-key" });
    await client.listAgents();
    expect(lastCapture?.headers["x-steward-key"]).toBe("my-secret-key");
  });

  it("sends Privy-style app secret Basic auth when app credentials are set", async () => {
    installMockFetch({ ok: true, data: [mockAgent] });
    const client = makeClient({ appId: "tenant-1/web-prod", appSecret: "stw_app_secret" });
    await client.listAgents();
    expect(lastCapture?.headers["x-steward-app-id"]).toBe("tenant-1/web-prod");
    expect(lastCapture?.headers.authorization).toBe(
      `Basic ${btoa("tenant-1/web-prod:stw_app_secret")}`,
    );
  });

  it("sends Authorization: Bearer header when bearerToken is set", async () => {
    installMockFetch({ ok: true, data: [mockAgent] });
    const client = makeClient({ bearerToken: "my-jwt-token" });
    await client.listAgents();
    expect(lastCapture?.headers.authorization).toBe("Bearer my-jwt-token");
  });

  it("bearerToken takes priority over apiKey when both are set", async () => {
    installMockFetch({ ok: true, data: [mockAgent] });
    const client = makeClient({
      apiKey: "my-api-key",
      bearerToken: "my-bearer",
    });
    await client.listAgents();
    expect(lastCapture?.headers.authorization).toBe("Bearer my-bearer");
    // apiKey should not be sent when bearerToken is present
    expect(lastCapture?.headers["x-steward-key"]).toBeUndefined();
  });

  it("sends X-Steward-Tenant header when tenantId is set", async () => {
    installMockFetch({ ok: true, data: [mockAgent] });
    const client = makeClient({ tenantId: "my-tenant-123" });
    await client.listAgents();
    expect(lastCapture?.headers["x-steward-tenant"]).toBe("my-tenant-123");
  });

  it("sends X-Steward-Platform-Key header when platformKey is set", async () => {
    installMockFetch({ ok: true, data: { users: [], limit: 50, offset: 0 } });
    const client = makeClient({ platformKey: "platform-secret" });
    await client.platformUsers.search("tenant-1");
    expect(lastCapture?.headers["x-steward-platform-key"]).toBe("platform-secret");
    expect(lastCapture?.headers.authorization).toBeUndefined();
    expect(lastCapture?.headers["x-steward-key"]).toBeUndefined();
  });

  it("does not send auth header when neither apiKey nor bearerToken is set", async () => {
    installMockFetch({ ok: true, data: [mockAgent] });
    await makeClient().listAgents();
    expect(lastCapture?.headers.authorization).toBeUndefined();
    expect(lastCapture?.headers["x-steward-key"]).toBeUndefined();
  });

  it("classifies recent-MFA API failures for sensitive-action step-up UX", () => {
    const fromMessage = new StewardApiError(
      "Wallet transaction signing requires a recent MFA step-up session",
      403,
    );
    expect(fromMessage.mfaRequired).toBe(true);
    expect(isStewardMfaRequiredError(fromMessage)).toBe(true);

    const fromData = new StewardApiError("Forbidden", 403, { mfaRequired: true as const });
    expect(fromData.mfaRequired).toBe(true);
    expect(isStewardMfaRequiredError(fromData)).toBe(true);

    const ordinary = new StewardApiError("Policy rejected transaction", 400);
    expect(ordinary.mfaRequired).toBe(false);
    expect(isStewardMfaRequiredError(ordinary)).toBe(false);
  });

  it("signs sensitive mutating requests when requestSigningSecret is configured", async () => {
    installMockFetch({ ok: true, data: { txHash: "0xdeadbeef" } });
    const requestSigningSecret = "request-signing-secret-with-enough-entropy";
    const client = makeClient({
      tenantId: "tenant-1",
      requestSigningSecret,
    });

    await client.signTransaction("agent-1", {
      to: "0x1234567890123456789012345678901234567890",
      value: "1000000000000000000",
    });

    expect(lastCapture?.headers["x-steward-request-timestamp"]).toMatch(/^\d+$/);
    expect(lastCapture?.headers["idempotency-key"]).toMatch(/^[\x21-\x7e]{8,255}$/);
    expect(lastCapture?.headers["x-steward-signing-key-id"]).toBeUndefined();
    expect(lastCapture?.headers["x-steward-signature"]).toMatch(/^v1=[0-9a-f]{64}$/);
    expect(lastCapture?.headers["x-steward-signature"]).toBe(
      await expectedServerSignature(lastCapture!, requestSigningSecret),
    );
  });

  it("sends request signing key ids on signed sensitive mutations", async () => {
    installMockFetch({ ok: true, data: { txHash: "0xdeadbeef" } });
    const client = makeClient({
      tenantId: "tenant-1",
      requestSigningSecret: "request-signing-secret-with-enough-entropy",
      requestSigningKeyId: "6dd98a21-fbb6-4a2d-a840-f89a527a4244",
    });

    await client.signTransaction("agent-1", {
      to: "0x1234567890123456789012345678901234567890",
      value: "1000000000000000000",
    });

    expect(lastCapture?.headers["x-steward-signing-key-id"]).toBe(
      "6dd98a21-fbb6-4a2d-a840-f89a527a4244",
    );
  });

  it("signs delegated sensitive requests with the server canonical signer headers", async () => {
    installMockFetch({ ok: true, data: { txHash: "0xdeadbeef" } });
    const requestSigningSecret = "request-signing-secret-with-enough-entropy";
    const client = makeClient({
      tenantId: "tenant-1",
      apiKey: "tenant-api-key",
      requestSigningSecret,
    });

    await client.signTransaction(
      "agent-1",
      {
        to: "0x1234567890123456789012345678901234567890",
        value: "1000000000000000000",
      },
      {
        signerId: "signer-a",
        signerSecret: "delegated-secret-a",
        keyQuorumId: "quorum-a",
        keyQuorumCredentials: [{ signerId: "signer-b", signerSecret: "delegated-secret-b" }],
      },
    );

    expect(lastCapture?.headers["x-steward-signature"]).toBe(
      await expectedServerSignature(lastCapture!, requestSigningSecret),
    );
  });

  it("does not sign non-sensitive requests", async () => {
    installMockFetch({ ok: true, data: [mockAgent] });
    const client = makeClient({
      requestSigningSecret: "request-signing-secret",
    });

    await client.listAgents();

    expect(lastCapture?.headers["x-steward-request-timestamp"]).toBeUndefined();
    expect(lastCapture?.headers["x-steward-signature"]).toBeUndefined();
  });

  it("signs /accounts and /global-wallet mutations (SEC-049 cross-SDK alignment)", async () => {
    // Wallet/account mutations are signed from Flutter but were sent unsigned
    // from the other SDKs before the prefix lists were aligned in lockstep.
    installMockFetch({ ok: true, data: { wallets: [] } });
    const client = makeClient({
      requestSigningSecret: "request-signing-secret-with-enough-entropy",
    });

    await client.accounts.create({ displayName: "ops" });
    expect(lastCapture?.method).toBe("POST");
    expect(new URL(lastCapture!.url).pathname).toBe("/accounts");
    expect(lastCapture?.headers["x-steward-signature"]).toMatch(/^v1=[0-9a-f]{64}$/);

    installMockFetch({ ok: true, data: {} });
    await client.approveGlobalWalletConsent({ appId: "app-1" });
    expect(lastCapture?.method).toBe("POST");
    expect(new URL(lastCapture!.url).pathname).toBe("/global-wallet/consent/approve");
    expect(lastCapture?.headers["x-steward-signature"]).toMatch(/^v1=[0-9a-f]{64}$/);
  });
});

// ─── HTTP Request Building Tests ──────────────────────────────────────────

describe("HTTP request building", () => {
  it("refuses redirects so Steward credentials cannot be replayed", async () => {
    installMockFetch({ ok: true, data: [mockAgent] });
    await makeClient({ apiKey: "tenant-key" }).listAgents();
    expect(lastCapture?.redirect).toBe("error");
  });

  it("listAgents → GET /agents", async () => {
    installMockFetch({ ok: true, data: [mockAgent] });
    await makeClient().listAgents();
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe("https://api.steward.example/agents?limit=200&offset=0");
  });

  it("getAgent → GET /agents/:id", async () => {
    installMockFetch({ ok: true, data: mockAgent });
    await makeClient().getAgent("agent-1");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe("https://api.steward.example/agents/agent-1");
  });

  it("getAgent encodes special characters in agentId", async () => {
    installMockFetch({ ok: true, data: mockAgent });
    await makeClient().getAgent("agent/with spaces");
    expect(lastCapture?.url).toContain(encodeURIComponent("agent/with spaces"));
  });

  it("createWallet → POST /agents with correct body", async () => {
    installMockFetch({ ok: true, data: mockAgent });
    await makeClient().createWallet("agent-1", "Test Agent", "platform-xyz");
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/agents");
    expect(lastCapture?.body).toEqual({
      id: "agent-1",
      name: "Test Agent",
      platformId: "platform-xyz",
    });
  });

  it("createWallet without platformId sends undefined/omitted field", async () => {
    installMockFetch({ ok: true, data: mockAgent });
    await makeClient().createWallet("agent-1", "Test Agent");
    expect(lastCapture?.body).toEqual({
      id: "agent-1",
      name: "Test Agent",
      platformId: undefined,
    });
  });

  it("signTransaction → POST /vault/:agentId/sign", async () => {
    installMockFetch({ ok: true, data: { txHash: "0xdeadbeef" } });
    const tx: SignTransactionInput = {
      to: "0x1234567890123456789012345678901234567890",
      value: "1000000000000000000",
      chainId: 8453,
    };
    await makeClient().signTransaction("agent-1", tx, {
      signerId: "signer-tx-1",
      signerSecret: "secret-tx-1",
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/vault/agent-1/sign");
    expect(lastCapture?.headers["x-steward-signer-id"]).toBe("signer-tx-1");
    expect(lastCapture?.headers["x-steward-signer-secret"]).toBe("secret-tx-1");
    expect(lastCapture?.body).toEqual(tx);
  });

  it("signTransaction can send key quorum credentials in headers", async () => {
    installMockFetch({ ok: true, data: { txHash: "0xdeadbeef" } });
    const tx: SignTransactionInput = {
      to: "0x1234567890123456789012345678901234567890",
      value: "1000000000000000000",
      chainId: 8453,
    };
    await makeClient().signTransaction("agent-1", tx, {
      keyQuorumId: "quorum-1",
      keyQuorumCredentials: [
        { signerId: "signer-1", signerSecret: "secret-1" },
        { signerId: "signer-2", signerSecret: "secret-2" },
      ],
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/vault/agent-1/sign");
    expect(lastCapture?.headers["x-steward-key-quorum-id"]).toBe("quorum-1");
    expect(JSON.parse(lastCapture?.headers["x-steward-key-quorum-credentials"] ?? "[]")).toEqual([
      { signerId: "signer-1", signerSecret: "secret-1" },
      { signerId: "signer-2", signerSecret: "secret-2" },
    ]);
    expect(lastCapture?.body).toEqual(tx);
  });

  it("signUserOperation → POST /vault/:agentId/sign-user-operation", async () => {
    installMockFetch({
      ok: true,
      data: {
        signature: "0xsig",
        userOperationHash: "0xhash",
        entryPoint: "0x0000000071727De22E5E9d8BAf0edAc6f37da032",
        chainId: 8453,
        txId: "tx-1",
      },
    });
    const input: SignUserOperationInput = {
      userOperation: {
        sender: "0x1234567890123456789012345678901234567890",
        nonce: "0",
        callData: "0x",
        verificationGasLimit: "100000",
        callGasLimit: "100000",
        preVerificationGas: "21000",
        maxPriorityFeePerGas: "1000000",
        maxFeePerGas: "2000000",
      },
      chainId: 8453,
      to: "0x1234567890123456789012345678901234567890",
      value: "0",
      referenceId: "userop-ref-1",
    };

    const result = await makeClient().signUserOperation("agent-1", input, {
      signerId: "signer-userop-1",
      signerSecret: "secret-userop-1",
    });

    expect(result.txId).toBe("tx-1");
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/vault/agent-1/sign-user-operation");
    expect(lastCapture?.headers["x-steward-signer-id"]).toBe("signer-userop-1");
    expect(lastCapture?.headers["x-steward-signer-secret"]).toBe("secret-userop-1");
    expect(lastCapture?.body).toEqual(input);
  });

  it("signAuthorization → POST /vault/:agentId/sign-authorization", async () => {
    installMockFetch({
      ok: true,
      data: {
        authorization: {
          contractAddress: "0x1234567890123456789012345678901234567890",
          chainId: 8453,
          nonce: 7,
          r: "0x01",
          s: "0x02",
          yParity: 1,
        },
        txId: "tx-auth-1",
      },
    });
    const input = {
      contractAddress: "0x1234567890123456789012345678901234567890",
      chainId: 8453,
      nonce: 7,
      referenceId: "auth-ref-1",
    };

    const result = await makeClient().signAuthorization("agent-1", input, {
      signerId: "signer-auth-1",
      signerSecret: "secret-auth-1",
    });

    expect(result.txId).toBe("tx-auth-1");
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/vault/agent-1/sign-authorization");
    expect(lastCapture?.headers["x-steward-signer-id"]).toBe("signer-auth-1");
    expect(lastCapture?.headers["x-steward-signer-secret"]).toBe("secret-auth-1");
    expect(lastCapture?.body).toEqual(input);
  });

  it("signSolanaTransaction forwards an explicit idempotency key", async () => {
    installMockFetch({
      ok: true,
      data: { txId: "tx-sol-1", signature: "signed", broadcast: false, chainId: 101 },
    });
    await makeClient().signSolanaTransaction(
      "agent-1",
      { transaction: "dHg=", broadcast: false, chainId: 101 },
      { idempotencyKey: "stable-solana-signing-key" },
    );
    expect(lastCapture?.headers["idempotency-key"]).toBe("stable-solana-signing-key");
  });

  it("signTypedData → POST /vault/:agentId/sign-typed-data", async () => {
    installMockFetch({ ok: true, data: { signature: "0xsig", txId: "typed-1" } });
    const input = {
      domain: { name: "Permit2", chainId: 8453 },
      types: { PermitSingle: [{ name: "spender", type: "address" }] },
      primaryType: "PermitSingle",
      value: { spender: "0x1234567890123456789012345678901234567890" },
    };

    const result = await makeClient().signTypedData("agent-1", input, {
      signerId: "signer-typed-1",
      signerSecret: "secret-typed-1",
    });

    expect(result.signature).toBe("0xsig");
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/vault/agent-1/sign-typed-data");
    expect(lastCapture?.headers["x-steward-signer-id"]).toBe("signer-typed-1");
    expect(lastCapture?.headers["x-steward-signer-secret"]).toBe("secret-typed-1");
    expect(lastCapture?.body).toEqual(input);
  });

  it("quoteTransfer → POST /vault/:agentId/actions/transfer/quote", async () => {
    installMockFetch({
      ok: true,
      data: {
        quoteId: "quote-1",
        type: "transfer",
        chainId: 8453,
        from: "0x0000000000000000000000000000000000000000",
        to: "0x1234567890123456789012345678901234567890",
        value: "1000",
        token: "native",
        expiresAt: "2026-05-25T00:00:00.000Z",
        request: {
          to: "0x1234567890123456789012345678901234567890",
          token: "native",
          value: "1000",
          chainId: 8453,
          broadcast: false,
          sponsor: true,
        },
      },
    });

    const quote = await makeClient().quoteTransfer("agent-1", {
      to: "0x1234567890123456789012345678901234567890",
      value: "1000",
      chainId: 8453,
      broadcast: false,
      sponsor: true,
    });

    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/vault/agent-1/actions/transfer/quote",
    );
    expect(lastCapture?.body).toMatchObject({ sponsor: true });
    expect(quote.request.sponsor).toBe(true);
  });

  it("createTransferAction → POST /vault/:agentId/actions/transfer", async () => {
    installMockFetch({
      ok: true,
      data: {
        id: "action-1",
        type: "transfer",
        status: "signed",
        chainId: 8453,
        to: "0x1234567890123456789012345678901234567890",
        value: "1000",
        signedTx: "0xsigned",
      },
    });

    const result = await makeClient().createTransferAction(
      "agent-1",
      {
        to: "0x1234567890123456789012345678901234567890",
        token: "0x4200000000000000000000000000000000000006",
        value: "1000",
        broadcast: false,
        referenceId: "transfer-ref-1",
        sponsor: true,
      },
      { signerId: "signer-transfer-1", signerSecret: "secret-transfer-1" },
    );

    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/vault/agent-1/actions/transfer");
    expect(lastCapture?.headers["x-steward-signer-id"]).toBe("signer-transfer-1");
    expect(lastCapture?.headers["x-steward-signer-secret"]).toBe("secret-transfer-1");
    expect(lastCapture?.body).toMatchObject({
      token: "0x4200000000000000000000000000000000000006",
      referenceId: "transfer-ref-1",
      sponsor: true,
    });
    expect(result.status).toBe("signed");
  });

  it("createSendCallsAction → POST /vault/:agentId/actions/send-calls", async () => {
    installMockFetch({
      ok: true,
      data: {
        id: "send-calls-1",
        type: "send_calls",
        status: "pending_approval",
        chainId: 8453,
        calls: [{ to: "0x1234567890123456789012345678901234567890", value: "1000" }],
        totalValue: "1000",
      },
    });

    const input = {
      calls: [{ to: "0x1234567890123456789012345678901234567890", value: "1000" }],
      chainId: 8453,
      broadcast: false,
      referenceId: "send-calls-ref-1",
      sponsor: true,
    };
    const result = await makeClient().createSendCallsAction("agent-1", input, {
      signerId: "signer-send-calls-1",
      signerSecret: "secret-send-calls-1",
    });

    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/vault/agent-1/actions/send-calls");
    expect(lastCapture?.headers["x-steward-signer-id"]).toBe("signer-send-calls-1");
    expect(lastCapture?.headers["x-steward-signer-secret"]).toBe("secret-send-calls-1");
    expect(lastCapture?.body).toEqual(input);
    expect(result.status).toBe("pending_approval");
    expect(result.totalValue).toBe("1000");
  });

  it("getTransferAction → GET /vault/:agentId/actions/:actionId", async () => {
    installMockFetch({
      ok: true,
      data: {
        id: "action-1",
        type: "transfer",
        status: "rejected",
        chainId: 8453,
        to: "0x1234567890123456789012345678901234567890",
        value: "1000",
      },
    });

    await makeClient().getTransferAction("agent-1", "action-1");

    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe("https://api.steward.example/vault/agent-1/actions/action-1");
  });

  it("preserves outcome_unknown transfer action status", async () => {
    installMockFetch({
      ok: true,
      data: {
        id: "action-unknown",
        type: "transfer",
        status: "outcome_unknown",
        chainId: 8453,
        to: "0x1234567890123456789012345678901234567890",
        value: "1000",
        token: "native",
        txHash: `0x${"ab".repeat(32)}`,
      },
    });

    const result = await makeClient().getTransferAction("agent-1", "action-unknown");
    expect(result.status).toBe("outcome_unknown");
  });

  it("user linked account helpers use /user/me/accounts", async () => {
    installMockFetch({
      ok: true,
      data: {
        accounts: [
          {
            id: "account-1",
            provider: "google",
            providerAccountId: "google-1",
            expiresAt: null,
          },
          {
            id: "cross-app-1",
            provider: "cross_app",
            providerAccountId: "tenant/client",
            expiresAt: null,
            type: "cross_app",
            embeddedWallets: [{ address: "0x123" }],
            smartWallets: [],
            providerApp: { id: "tenant/client", name: "Consumer App", logoUrl: null },
            firstVerifiedAt: new Date().toISOString(),
            latestVerifiedAt: new Date().toISOString(),
          },
        ],
        primaryLoginMethods: [{ provider: "email", providerAccountId: "user@example.test" }],
      },
    });
    const accounts = await makeClient({ bearerToken: "user-token" }).listUserAccounts();
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/accounts");
    expect(accounts.accounts[0].provider).toBe("google");
    expect(accounts.accounts[1]).toMatchObject({
      provider: "cross_app",
      providerAccountId: "tenant/client",
      embeddedWallets: [{ address: "0x123" }],
      providerApp: { id: "tenant/client", name: "Consumer App", logoUrl: null },
    });

    installMockFetch({ ok: true, data: { deleted: true, issuedBefore: 123 } });
    await makeClient({ bearerToken: "user-token" }).unlinkUserAccount("google", "google-1");
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/accounts/google/google-1");

    installMockFetch(
      {
        ok: false,
        error: "Internal server error",
        data: { accountUnlinked: false, sessionsRevoked: true, issuedBefore: 456 },
      },
      500,
    );
    try {
      await makeClient({ bearerToken: "user-token" }).unlinkUserAccount("google", "google-1");
      throw new Error("expected unlink failure");
    } catch (error) {
      expect(error).toBeInstanceOf(StewardApiError);
      expect((error as StewardApiError).data).toEqual({
        accountUnlinked: false,
        sessionsRevoked: true,
        issuedBefore: 456,
      });
    }
  });

  it("getUserAccount → GET /user/me/account", async () => {
    installMockFetch({
      ok: true,
      data: {
        id: "user-1",
        type: "user",
        userId: "user-1",
        tenantId: "personal-user-1",
        email: "user@example.test",
        emailVerified: true,
        name: null,
        image: null,
        walletAddress: "0x1234567890123456789012345678901234567890",
        walletChain: "ethereum",
        customMetadata: {},
        linkedAccounts: [],
        primaryLoginMethods: [{ provider: "email", providerAccountId: "user@example.test" }],
        wallet: {
          id: "user-wallet-user-1",
          agentId: "user-wallet-user-1",
          walletAddress: "0x1234567890123456789012345678901234567890",
          walletAddresses: { evm: "0x1234567890123456789012345678901234567890" },
          createdAt: new Date().toISOString(),
        },
        walletAddresses: { evm: "0x1234567890123456789012345678901234567890" },
        wallets: [],
        balances: { evm: null, unavailableReason: "mocked" },
        portfolio: {
          chainId: 8453,
          walletAddress: "0x1234567890123456789012345678901234567890",
          native: null,
          tokens: [],
          totalUsd: null,
          totalUsdText: null,
          unavailableReason: "mocked",
        },
        spend: { todayWei: "0", weekWei: "0", monthWei: "0" },
        capabilities: ["sign_transaction"],
        sponsorship: { enabled: false, provider: null },
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      },
    });

    const account = await makeClient({ bearerToken: "user-token" }).getUserAccount({
      chainId: 8453,
      tokens: ["0x1111111111111111111111111111111111111111"],
    });
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/user/me/account?chainId=8453&tokens=0x1111111111111111111111111111111111111111",
    );
    expect(account.type).toBe("user");
    expect(account.wallet?.agentId).toBe("user-wallet-user-1");

    await makeClient({ bearerToken: "user-token" }).getUserAccountAggregation({
      chainId: 8453,
      tokens: ["0x1111111111111111111111111111111111111111"],
    });
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/user/me/aggregation?chainId=8453&tokens=0x1111111111111111111111111111111111111111",
    );
  });

  it("global wallet helpers call consent and read-only RPC endpoints", async () => {
    installMockFetch({
      ok: true,
      data: {
        app: {
          id: "client",
          appId: "tenant/client",
          tenantId: "tenant",
          name: "Wallet App",
          environment: "production",
          origin: "https://wallet.example.test",
          redirectUri: "https://wallet.example.test/callback",
        },
        requestedScopes: ["eth_accounts"],
        wallet: { agentId: "user-wallet-user-1-2", address: "0x123", walletIndex: 2 },
        consent: null,
      },
    });
    await makeClient({ bearerToken: "user-token" }).getGlobalWalletConsentRequest({
      appId: "tenant/client",
      origin: "https://wallet.example.test",
      redirectUri: "https://wallet.example.test/callback",
      scopes: ["eth_accounts"],
      walletIndex: 2,
    });
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/global-wallet/consent/request?app_id=tenant%2Fclient&origin=https%3A%2F%2Fwallet.example.test&redirect_uri=https%3A%2F%2Fwallet.example.test%2Fcallback&wallet_index=2&scope=eth_accounts",
    );

    installMockFetch({
      ok: true,
      data: {
        consent: {
          id: "consent-1",
          tenantId: "tenant",
          clientId: "client",
          appId: "tenant/client",
          origin: "https://wallet.example.test",
          redirectUri: "https://wallet.example.test/callback",
          walletAgentId: "user-wallet-user-1-2",
          walletAddress: "0x123",
          walletIndex: 2,
          scopes: ["eth_accounts"],
          status: "active",
          grantedAt: new Date().toISOString(),
          lastUsedAt: null,
          expiresAt: null,
          revokedAt: null,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        },
        wallet: { agentId: "user-wallet-user-1-2", address: "0x123", walletIndex: 2 },
      },
    });
    await makeClient({ bearerToken: "user-token" }).approveGlobalWalletConsent({
      appId: "tenant/client",
      origin: "https://wallet.example.test",
      redirectUri: "https://wallet.example.test/callback",
      scopes: ["eth_accounts"],
      walletIndex: 2,
    });
    expect(lastCapture?.url).toBe("https://api.steward.example/global-wallet/consent/approve");
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.body).toMatchObject({
      app_id: "tenant/client",
      origin: "https://wallet.example.test",
      redirect_uri: "https://wallet.example.test/callback",
      scopes: ["eth_accounts"],
      wallet_index: 2,
    });

    installMockFetch({
      ok: true,
      data: {
        confirmationId: "confirmation-1",
        method: "personal_sign",
        wallet: { agentId: "user-wallet-user-1-2", address: "0x123", walletIndex: 2 },
        expiresAt: new Date().toISOString(),
      },
    });
    const confirmation = await makeClient({ bearerToken: "user-token" }).confirmGlobalWalletAction({
      appId: "tenant/client",
      origin: "https://wallet.example.test",
      method: "personal_sign",
      params: ["hello", "0x123"],
      walletIndex: 2,
    });
    expect(lastCapture?.url).toBe("https://api.steward.example/global-wallet/rpc/confirm");
    expect(lastCapture?.body).toMatchObject({
      app_id: "tenant/client",
      origin: "https://wallet.example.test",
      method: "personal_sign",
      params: ["hello", "0x123"],
      wallet_index: 2,
    });
    expect(confirmation.confirmationId).toBe("confirmation-1");

    installMockFetch({
      ok: true,
      data: {
        method: "eth_sendTransaction",
        wallet: { address: "0x123", agentId: "user-wallet-user-1-2", walletIndex: 2 },
        transaction: {
          from: "0x123",
          to: "0x0000000000000000000000000000000000000001",
          valueWei: "1",
          chainId: 8453,
        },
        blocked: false,
        riskLevel: "medium",
        warnings: [],
        confirmationRequired: true,
        executionSupported: false,
        unsupportedReason: "execution disabled",
      },
    });
    const scan = await makeClient({ bearerToken: "user-token" }).scanGlobalWalletTransaction({
      appId: "tenant/client",
      origin: "https://wallet.example.test",
      walletIndex: 2,
      params: [
        {
          from: "0x123",
          to: "0x0000000000000000000000000000000000000001",
          value: "0x1",
        },
      ],
    });
    expect(lastCapture?.url).toBe("https://api.steward.example/global-wallet/rpc/scan");
    expect(lastCapture?.body).toMatchObject({
      app_id: "tenant/client",
      origin: "https://wallet.example.test",
      method: "eth_sendTransaction",
      wallet_index: 2,
      params: [
        {
          from: "0x123",
          to: "0x0000000000000000000000000000000000000001",
          value: "0x1",
        },
      ],
    });
    expect(scan.executionSupported).toBe(false);

    installMockFetch({
      ok: true,
      data: {
        confirmationId: "tx-confirmation-1",
        method: "eth_sendTransaction",
        wallet: { agentId: "user-wallet-user-1-2", address: "0x123", walletIndex: 2 },
        expiresAt: new Date().toISOString(),
      },
    });
    const transactionConfirmation = await makeClient({
      bearerToken: "user-token",
    }).confirmGlobalWalletAction({
      appId: "tenant/client",
      origin: "https://wallet.example.test",
      method: "eth_sendTransaction",
      walletIndex: 2,
      params: [
        {
          from: "0x123",
          to: "0x0000000000000000000000000000000000000001",
          value: "0x1",
        },
      ],
    });
    expect(lastCapture?.url).toBe("https://api.steward.example/global-wallet/rpc/confirm");
    expect(lastCapture?.body).toMatchObject({
      app_id: "tenant/client",
      origin: "https://wallet.example.test",
      method: "eth_sendTransaction",
      wallet_index: 2,
    });
    expect(transactionConfirmation.method).toBe("eth_sendTransaction");

    installMockFetch({ ok: true, data: { jsonrpc: "2.0", id: 1, result: ["0x123"] } });
    const rpc = await makeClient({ bearerToken: "user-token" }).globalWalletRpc<string[]>({
      appId: "tenant/client",
      origin: "https://wallet.example.test",
      method: "eth_accounts",
      id: 1,
      walletIndex: 2,
    });
    expect(lastCapture?.url).toBe("https://api.steward.example/global-wallet/rpc");
    expect(lastCapture?.body).toMatchObject({
      app_id: "tenant/client",
      origin: "https://wallet.example.test",
      method: "eth_accounts",
      id: 1,
      wallet_index: 2,
    });
    expect(rpc.result).toEqual(["0x123"]);
  });

  it("user Ethereum wallet link helpers use proof endpoints", async () => {
    installMockFetch({
      ok: true,
      data: {
        nonce: "nonce-1",
        message: "message-to-sign",
        expiresIn: 300,
        address: "0x1234567890123456789012345678901234567890",
      },
    });
    const nonce = await makeClient({
      bearerToken: "user-token",
    }).createUserEthereumWalletLinkNonce("0x1234567890123456789012345678901234567890");
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/user/me/accounts/wallet/ethereum/nonce",
    );
    expect(lastCapture?.body).toEqual({
      address: "0x1234567890123456789012345678901234567890",
    });
    expect(nonce.message).toBe("message-to-sign");

    installMockFetch({
      ok: true,
      data: {
        account: {
          id: "account-1",
          provider: "wallet:ethereum",
          providerAccountId: "0x1234567890123456789012345678901234567890",
          expiresAt: null,
        },
        isNew: true,
      },
    });
    const linked = await makeClient({ bearerToken: "user-token" }).linkUserEthereumWallet({
      address: "0x1234567890123456789012345678901234567890",
      message: "message-to-sign",
      signature: "0xsig",
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/accounts/wallet/ethereum");
    expect(linked.account.provider).toBe("wallet:ethereum");
  });

  it("user wallet recovery setup uses the one-time recovery provisioning endpoint", async () => {
    installMockFetch({
      ok: true,
      data: {
        wallet: {
          agentId: "user-wallet-user-1",
          walletAddress: "0x1234567890123456789012345678901234567890",
          recoverable: true,
        },
        recovery: {
          type: "bip39",
          mnemonic:
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
          warning: "shown once",
        },
      },
    });
    const result = await makeClient({ bearerToken: "user-token" }).setupUserWalletRecovery();
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/wallet/recovery/setup");
    expect(result.wallet.recoverable).toBe(true);
    expect(result.recovery.type).toBe("bip39");

    installMockFetch({
      ok: true,
      data: {
        wallet: {
          agentId: "user-wallet-user-1-2",
          walletAddress: "0x2234567890123456789012345678901234567890",
          recoverable: true,
          walletIndex: 2,
        },
        recovery: {
          type: "bip39",
          mnemonic:
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
          warning: "shown once",
        },
      },
    });
    const indexed = await makeClient({ bearerToken: "user-token" }).setupUserWalletRecovery({
      walletIndex: 2,
    });
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/wallet/recovery/setup");
    expect(lastCapture?.body).toEqual({ walletIndex: 2 });
    expect(indexed.wallet.walletIndex).toBe(2);
  });

  it("authenticated user wallet helpers cover provision, balance, policies, and history", async () => {
    installMockFetch({
      ok: true,
      data: {
        agentId: "user-wallet-user-1",
        walletAddress: "0x1234567890123456789012345678901234567890",
      },
    });
    const created = await makeClient({ bearerToken: "user-token" }).createUserWallet();
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/wallet");
    expect(created.agentId).toBe("user-wallet-user-1");

    installMockFetch({
      ok: true,
      data: {
        agentId: "user-wallet-user-1-1",
        walletAddress: "0x2234567890123456789012345678901234567890",
        walletIndex: 1,
      },
    });
    const indexedCreated = await makeClient({ bearerToken: "user-token" }).createUserWallet({
      walletIndex: 1,
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/wallet");
    expect(lastCapture?.body).toEqual({ walletIndex: 1 });
    expect(indexedCreated.walletIndex).toBe(1);

    installMockFetch({
      ok: true,
      data: {
        agentId: "user-wallet-user-1",
        walletAddress: "0x1234567890123456789012345678901234567890",
        balances: {
          native: "1000000000000000000",
          nativeFormatted: "1.0",
          chainId: 8453,
          symbol: "ETH",
        },
      },
    });
    const balance = await makeClient({ bearerToken: "user-token" }).getUserWalletBalance(8453);
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/wallet?chainId=8453");
    expect(balance.balances.chainId).toBe(8453);

    installMockFetch({
      ok: true,
      data: {
        agentId: "user-wallet-user-1-1",
        walletAddress: "0x2234567890123456789012345678901234567890",
        walletIndex: 1,
        balances: {
          native: "0",
          nativeFormatted: "0",
          chainId: 8453,
          symbol: "ETH",
        },
      },
    });
    await makeClient({ bearerToken: "user-token" }).getUserWalletBalance({
      chainId: 8453,
      walletIndex: 1,
    });
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/user/me/wallet?chainId=8453&walletIndex=1",
    );

    installMockFetch({
      ok: true,
      data: [
        {
          id: "policy-1",
          type: "spending-limit",
          enabled: true,
          config: { maxPerTx: "1000" },
        },
      ],
    });
    const policies = await makeClient({ bearerToken: "user-token" }).getUserWalletPolicies({
      walletIndex: 1,
    });
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/user/me/wallet/policies?walletIndex=1",
    );
    expect(policies[0]?.type).toBe("spending-limit");

    installMockFetch({
      ok: true,
      data: {
        transactions: [
          {
            id: "tx-1",
            agentId: "user-wallet-user-1",
            status: "signed",
            request: {
              agentId: "user-wallet-user-1",
              tenantId: "personal-user-1",
              to: "0x1111111111111111111111111111111111111111",
              value: "1000",
              chainId: 8453,
            },
            policyResults: [],
            createdAt: "2026-06-01T00:00:00.000Z",
          },
        ],
        limit: 10,
        offset: 20,
      },
    });
    const history = await makeClient({ bearerToken: "user-token" }).getUserWalletHistory({
      limit: 10,
      offset: 20,
      walletIndex: 1,
    });
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/user/me/wallet/history?limit=10&offset=20&walletIndex=1",
    );
    expect(history.transactions[0]?.createdAt).toBeInstanceOf(Date);
  });

  it("authenticated user wallet signer helpers use walletIndex-aware signer routes", async () => {
    const mockSigner = {
      id: "signer-1",
      tenantId: "personal-user-1",
      agentId: "user-wallet-user-1-2",
      signerType: "delegated",
      subjectType: "external",
      subjectId: "device-1",
      keyType: "hmac",
      publicKey: null,
      address: null,
      chainFamily: null,
      label: "Laptop",
      permissions: ["sign_transaction"],
      policyIds: [],
      metadata: {},
      hasCredential: true,
      status: "active",
      createdBy: "user-1",
      createdAt: "2026-06-04T00:00:00.000Z",
      updatedAt: "2026-06-04T00:00:00.000Z",
    };

    installMockFetch({
      ok: true,
      data: { signers: [mockSigner] },
    });
    const signers = await makeClient({ bearerToken: "user-token" }).listUserWalletSigners({
      walletIndex: 2,
      status: "active",
    });
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/user/me/wallet/signers?walletIndex=2&status=active",
    );
    expect(signers[0]?.id).toBe("signer-1");

    installMockFetch({
      ok: true,
      data: { ...mockSigner, credentialSecret: "stwd_signer_secret" },
    });
    const created = await makeClient({ bearerToken: "user-token" }).createUserWalletSigner({
      walletIndex: 2,
      subjectId: "device-1",
      label: "Laptop",
      permissions: ["sign_transaction"],
      metadata: { device: "laptop" },
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/wallet/signers");
    expect(lastCapture?.body).toEqual({
      subjectId: "device-1",
      label: "Laptop",
      permissions: ["sign_transaction"],
      metadata: { device: "laptop" },
      walletIndex: 2,
    });
    expect(created.credentialSecret).toBe("stwd_signer_secret");

    installMockFetch({
      ok: true,
      data: { ...mockSigner, status: "revoked" },
    });
    const revoked = await makeClient({ bearerToken: "user-token" }).revokeUserWalletSigner(
      "signer/1",
      { walletIndex: 2 },
    );
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/user/me/wallet/signers/signer%2F1?walletIndex=2",
    );
    expect(revoked.status).toBe("revoked");
  });

  it("user wallet recovery restore sends the mnemonic once and does not expect it back", async () => {
    installMockFetch({
      ok: true,
      data: {
        wallet: {
          agentId: "user-wallet-user-1",
          walletAddress: "0x1234567890123456789012345678901234567890",
          recoverable: true,
          restoredExisting: true,
        },
        recovery: {
          type: "bip39",
          restored: true,
        },
      },
    });
    const mnemonic =
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const result = await makeClient({ bearerToken: "user-token" }).restoreUserWalletRecovery({
      mnemonic,
      walletIndex: 3,
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/wallet/recovery/restore");
    expect(lastCapture?.body).toEqual({ mnemonic, walletIndex: 3 });
    expect(result.wallet.restoredExisting).toBe(true);
    expect(result.recovery).toEqual({ type: "bip39", restored: true });
    expect("mnemonic" in result.recovery).toBe(false);
  });

  it("authenticated user wallet signing helpers use user-wallet routes", async () => {
    const transfer = {
      to: "0x1111111111111111111111111111111111111111",
      value: "1000",
      chainId: 8453,
      broadcast: true,
    };
    installMockFetch({
      ok: true,
      data: {
        txId: "tx-1",
        txHash: "0xabc",
      },
    });
    const signed = await makeClient({ bearerToken: "user-token" }).signUserWalletTransaction(
      transfer,
      { idempotencyKey: "idem-user-transfer-1" },
    );
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/wallet/sign");
    expect(lastCapture?.headers["idempotency-key"]).toBe("idem-user-transfer-1");
    expect(lastCapture?.body).toEqual(transfer);
    expect(signed.txHash).toBe("0xabc");

    installMockFetch({
      ok: true,
      data: {
        txId: "tx-2",
        txHash: "0xdef",
      },
    });
    await makeClient({ bearerToken: "user-token" }).signUserWalletTransaction(
      { ...transfer, walletIndex: 2 },
      { idempotencyKey: "idem-user-transfer-2" },
    );
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/wallet/sign");
    expect(lastCapture?.body).toEqual({ ...transfer, walletIndex: 2 });

    installMockFetch({
      ok: true,
      data: {
        signature: "0xsig",
        address: "0x1234567890123456789012345678901234567890",
      },
    });
    const message = await makeClient({ bearerToken: "user-token" }).signUserWalletMessage("hello", {
      walletIndex: 2,
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/wallet/sign-message");
    expect(lastCapture?.body).toEqual({ message: "hello", walletIndex: 2 });
    expect(message.signature).toBe("0xsig");
  });

  it("user pregenerated wallet claim posts tenant id and one-time claim token", async () => {
    installMockFetch({
      ok: true,
      data: {
        agentId: "user-wallet-user-1-2",
        walletAddress: "0x1234567890123456789012345678901234567890",
        walletIndex: 2,
        claimed: true,
      },
    });
    const result = await makeClient({ bearerToken: "user-token" }).claimPregeneratedUserWallet({
      tenantId: "app-tenant",
      claimToken: "stwd_claim_secret",
      walletIndex: 2,
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/wallet/claim-pregenerated");
    expect(lastCapture?.body).toEqual({
      tenantId: "app-tenant",
      claimToken: "stwd_claim_secret",
      walletIndex: 2,
    });
    expect(result.claimed).toBe(true);
    expect(result.walletIndex).toBe(2);
  });

  it("user Solana wallet link helpers use proof endpoints", async () => {
    installMockFetch({
      ok: true,
      data: {
        nonce: "nonce-1",
        message: "message-to-sign",
        expiresIn: 300,
        publicKey: "zshVFXnC99G1ijob5dm9xS1hhSsgzC5PbDaLzSXPdct",
      },
    });
    const nonce = await makeClient({
      bearerToken: "user-token",
    }).createUserSolanaWalletLinkNonce("zshVFXnC99G1ijob5dm9xS1hhSsgzC5PbDaLzSXPdct");
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/user/me/accounts/wallet/solana/nonce",
    );
    expect(lastCapture?.body).toEqual({
      publicKey: "zshVFXnC99G1ijob5dm9xS1hhSsgzC5PbDaLzSXPdct",
    });
    expect(nonce.message).toBe("message-to-sign");

    installMockFetch({
      ok: true,
      data: {
        account: {
          id: "account-1",
          provider: "wallet:solana",
          providerAccountId: "zshVFXnC99G1ijob5dm9xS1hhSsgzC5PbDaLzSXPdct",
          expiresAt: null,
        },
        isNew: true,
      },
    });
    const linked = await makeClient({ bearerToken: "user-token" }).linkUserSolanaWallet({
      publicKey: "zshVFXnC99G1ijob5dm9xS1hhSsgzC5PbDaLzSXPdct",
      message: "message-to-sign",
      signature: "solana-sig",
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/accounts/wallet/solana");
    expect(linked.account.provider).toBe("wallet:solana");
  });

  it("user OAuth account link helpers use state challenge and provider token endpoints", async () => {
    installMockFetch({
      ok: true,
      data: {
        state: "oauth-state",
        redirectUri: "https://app.example.test/auth/callback",
        expiresIn: 300,
      },
    });
    const challenge = await makeClient({
      bearerToken: "user-token",
    }).createUserOAuthAccountLinkChallenge("github", {
      redirectUri: "https://app.example.test/auth/callback",
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/user/me/accounts/oauth/github/challenge",
    );
    expect(lastCapture?.body).toEqual({
      redirectUri: "https://app.example.test/auth/callback",
    });
    expect(challenge.state).toBe("oauth-state");

    installMockFetch({
      ok: true,
      data: {
        account: {
          id: "account-1",
          provider: "github",
          providerAccountId: "gh-1",
          expiresAt: null,
        },
        isNew: true,
      },
    });
    const linked = await makeClient({ bearerToken: "user-token" }).linkUserOAuthAccount("github", {
      code: "oauth-code",
      redirectUri: "https://app.example.test/auth/callback",
      state: "oauth-state",
      codeVerifier: "verifier",
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/user/me/accounts/oauth/github/token",
    );
    expect(lastCapture?.body).toEqual({
      code: "oauth-code",
      redirectUri: "https://app.example.test/auth/callback",
      state: "oauth-state",
      codeVerifier: "verifier",
    });
    expect(linked.account.provider).toBe("github");
  });

  it("user phone account link helpers use OTP endpoints", async () => {
    installMockFetch({
      ok: true,
      data: { phone: "***0123", expiresAt: "2026-05-27T12:00:00.000Z" },
    });
    const send = await makeClient({ bearerToken: "user-token" }).sendUserPhoneAccountLinkOtp(
      "+14155550123",
    );
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/accounts/phone/sms/send");
    expect(lastCapture?.body).toEqual({ phone: "+14155550123" });
    expect(send.phone).toBe("***0123");

    installMockFetch({
      ok: true,
      data: {
        account: {
          id: "account-1",
          provider: "phone",
          providerAccountId: "phone:hash",
          expiresAt: null,
        },
        isNew: true,
      },
    });
    const linked = await makeClient({ bearerToken: "user-token" }).verifyUserPhoneAccountLinkOtp({
      phone: "+14155550123",
      code: "123456",
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/accounts/phone/sms/verify");
    expect(lastCapture?.body).toEqual({ phone: "+14155550123", code: "123456" });
    expect(linked.account.provider).toBe("phone");
  });

  it("user phone account link verify surfaces only a string error code", async () => {
    for (const code of ["mfa_code_attempts_exhausted", undefined, 42]) {
      installMockFetch(
        { ok: false, error: "Try later", code, data: { results: [] }, token: "not public" },
        429,
      );
      const error = await makeClient({ bearerToken: "user-token" })
        .verifyUserPhoneAccountLinkOtp({ phone: "+14155550123", code: "123456" }, "whatsapp")
        .catch((err: unknown) => err);
      expect(lastCapture?.url).toBe(
        "https://api.steward.example/user/me/accounts/phone/whatsapp/verify",
      );
      expect(error).toBeInstanceOf(StewardApiError);
      expect(error).toMatchObject({
        message: "Try later",
        status: 429,
        code: typeof code === "string" ? code : undefined,
        data: { results: [] },
      });
      expect(error).not.toHaveProperty("token");
      expect(JSON.stringify((error as StewardApiError).data)).not.toContain("not public");
    }
  });

  it("user Telegram and Farcaster account link helpers use social proof endpoints", async () => {
    installMockFetch({
      ok: true,
      data: { challengeId: "telegram-challenge", expiresIn: 300 },
    });
    const telegramChallenge = await makeClient({
      bearerToken: "user-token",
    }).createUserTelegramAccountLinkChallenge();
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/user/me/accounts/telegram/challenge",
    );
    expect(telegramChallenge.challengeId).toBe("telegram-challenge");

    installMockFetch({
      ok: true,
      data: {
        account: {
          id: "account-1",
          provider: "telegram",
          providerAccountId: "424242",
          expiresAt: null,
        },
        isNew: true,
      },
    });
    const telegram = await makeClient({ bearerToken: "user-token" }).linkUserTelegramAccount({
      id: "424242",
      auth_date: 1_778_200_000,
      hash: "a".repeat(64),
      challengeId: "telegram-challenge",
    });
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/accounts/telegram");
    expect(telegram.account.provider).toBe("telegram");

    installMockFetch({ ok: true, data: { nonce: "farcaster-nonce", expiresIn: 300 } });
    const farcasterNonce = await makeClient({
      bearerToken: "user-token",
    }).createUserFarcasterAccountLinkNonce();
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/accounts/farcaster/nonce");
    expect(farcasterNonce.nonce).toBe("farcaster-nonce");

    installMockFetch({
      ok: true,
      data: {
        account: {
          id: "account-2",
          provider: "farcaster",
          providerAccountId: "address:0x0000000000000000000000000000000000000001",
          expiresAt: null,
        },
        isNew: true,
      },
    });
    const farcaster = await makeClient({ bearerToken: "user-token" }).linkUserFarcasterAccount({
      message: "siwf-message",
      signature: `0x${"a".repeat(130)}`,
      custodyAddress: "0x0000000000000000000000000000000000000001",
      fid: "4242",
    });
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/accounts/farcaster");
    expect(farcaster.account.provider).toBe("farcaster");
  });

  it("getPolicies → GET /agents/:id/policies", async () => {
    installMockFetch({ ok: true, data: [mockPolicy] });
    await makeClient().getPolicies("agent-1");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe("https://api.steward.example/agents/agent-1/policies");
  });

  it("tenant config helpers preserve allowedOrigins and theme assets", async () => {
    installMockFetch({
      ok: true,
      data: {
        tenantId: "tenant-1",
        policyExposure: {},
        policyTemplates: [],
        secretRoutePresets: [],
        approvalConfig: {},
        featureFlags: {
          embeddedWallets: {
            createOnLogin: "users-without-wallets",
          },
        },
        theme: {
          logoUrl: "https://assets.example.test/logo.png",
          faviconUrl: "https://assets.example.test/favicon.ico",
        },
        allowedOrigins: ["https://app.example.test", "http://localhost:3000"],
      },
    });

    const config = await makeClient({ bearerToken: "user-token" }).getTenantConfig("tenant-1");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe("https://api.steward.example/tenants/tenant-1/config");
    expect(config.allowedOrigins).toEqual(["https://app.example.test", "http://localhost:3000"]);
    expect(config.theme?.logoUrl).toBe("https://assets.example.test/logo.png");
    expect(config.theme?.faviconUrl).toBe("https://assets.example.test/favicon.ico");
    expect(config.featureFlags?.embeddedWallets?.createOnLogin).toBe("users-without-wallets");

    installMockFetch({
      ok: true,
      data: {
        tenantId: "tenant-1",
        policyExposure: {},
        policyTemplates: [],
        secretRoutePresets: [],
        approvalConfig: {},
        featureFlags: {},
        allowedOrigins: ["https://dashboard.example.test"],
      },
    });

    await makeClient({ bearerToken: "user-token" }).updateTenantConfig("tenant-1", {
      allowedOrigins: ["https://dashboard.example.test"],
      featureFlags: {
        embeddedWallets: {
          createOnLogin: "all-users",
        },
      },
      theme: {
        logoUrl: "https://assets.example.test/new-logo.png",
        faviconUrl: "https://assets.example.test/new-favicon.ico",
      },
    });
    expect(lastCapture?.method).toBe("PUT");
    expect(lastCapture?.body).toEqual({
      allowedOrigins: ["https://dashboard.example.test"],
      featureFlags: {
        embeddedWallets: {
          createOnLogin: "all-users",
        },
      },
      theme: {
        logoUrl: "https://assets.example.test/new-logo.png",
        faviconUrl: "https://assets.example.test/new-favicon.ico",
      },
    });
  });

  it("app origin helpers use tenant app-origin aliases", async () => {
    installMockFetch({ ok: true, data: { entries: ["https://app.example.test"] } });
    const entries = await makeClient({ bearerToken: "user-token" }).listAppOrigins("tenant/one");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent("tenant/one")}/app-origins`,
    );
    expect(entries).toEqual(["https://app.example.test"]);

    installMockFetch({
      ok: true,
      data: { entries: ["https://app.example.test", "https://dashboard.example.test"] },
    });
    await makeClient({ bearerToken: "user-token" }).addAppOrigin(
      "tenant/one",
      "https://dashboard.example.test",
    );
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.body).toEqual({ origins: ["https://dashboard.example.test"] });

    installMockFetch({ ok: true, data: { entries: ["https://app.example.test"] } });
    await makeClient({ bearerToken: "user-token" }).removeAppOrigins("tenant/one", [
      "https://dashboard.example.test",
    ]);
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.body).toEqual({ origins: ["https://dashboard.example.test"] });
  });

  it("redirect URL helpers use tenant redirect-url aliases", async () => {
    installMockFetch({ ok: true, data: { entries: ["https://app.example.test/callback"] } });
    const entries = await makeClient({ bearerToken: "user-token" }).listRedirectUrls("tenant/one");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent("tenant/one")}/redirect-urls`,
    );
    expect(entries).toEqual(["https://app.example.test/callback"]);

    installMockFetch({
      ok: true,
      data: {
        entries: ["https://app.example.test/callback", "https://dashboard.example.test/auth"],
      },
    });
    await makeClient({ bearerToken: "user-token" }).addRedirectUrl(
      "tenant/one",
      "https://dashboard.example.test/auth",
    );
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.body).toEqual({ urls: ["https://dashboard.example.test/auth"] });

    installMockFetch({ ok: true, data: { entries: ["https://app.example.test/callback"] } });
    await makeClient({ bearerToken: "user-token" }).removeRedirectUrls("tenant/one", [
      "https://dashboard.example.test/auth",
    ]);
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.body).toEqual({ urls: ["https://dashboard.example.test/auth"] });
  });

  it("app client helpers use tenant app-client aliases", async () => {
    const clients = [
      {
        id: "web-prod",
        name: "Production Web",
        environment: "production" as const,
        enabled: true,
        isDefault: true,
        allowedOrigins: ["https://app.example.test"],
        allowedRedirectUrls: ["https://app.example.test/auth/callback"],
        embeddedWallets: { createOnLogin: "users-without-wallets" as const },
      },
    ];

    installMockFetch({ ok: true, data: { clients } });
    const listed = await makeClient({ bearerToken: "user-token" }).listTenantAppClients(
      "tenant/one",
    );
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent("tenant/one")}/app-clients`,
    );
    expect(listed).toEqual(clients);

    installMockFetch({ ok: true, data: { clients } });
    await makeClient({ bearerToken: "user-token" }).replaceTenantAppClients("tenant/one", clients);
    expect(lastCapture?.method).toBe("PUT");
    expect(lastCapture?.body).toEqual({ clients });

    installMockFetch({ ok: true, data: { client: clients[0] } });
    await makeClient({ bearerToken: "user-token" }).createTenantAppClient("tenant/one", clients[0]);
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.body).toEqual({ client: clients[0] });

    installMockFetch({ ok: true, data: { clients: [] } });
    await makeClient({ bearerToken: "user-token" }).deleteTenantAppClient("tenant/one", "web/prod");
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent("tenant/one")}/app-clients/${encodeURIComponent("web/prod")}`,
    );

    installMockFetch({
      ok: true,
      data: {
        appId: "tenant/one/web-prod",
        secrets: [
          {
            id: "secret-1",
            tenantId: "tenant/one",
            clientId: "web-prod",
            appId: "tenant/one/web-prod",
            secretPrefix: "stw_app_1234...abcd",
            status: "active",
            createdAt: "2026-05-28T12:00:00.000Z",
            updatedAt: "2026-05-28T12:00:00.000Z",
            expiresAt: null,
            revokedAt: null,
          },
        ],
      },
    });
    const secretList = await makeClient({ bearerToken: "user-token" }).listTenantAppClientSecrets(
      "tenant/one",
      "web-prod",
    );
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent("tenant/one")}/app-clients/web-prod/secrets`,
    );
    expect(secretList.secrets[0].secretPrefix).toBe("stw_app_1234...abcd");

    installMockFetch({
      ok: true,
      data: {
        appId: "tenant/one/web-prod",
        appSecret: "stw_app_new",
        secret: {
          id: "secret-2",
          tenantId: "tenant/one",
          clientId: "web-prod",
          appId: "tenant/one/web-prod",
          secretPrefix: "stw_app_new...wxyz",
          status: "active",
          createdAt: "2026-05-28T12:05:00.000Z",
          updatedAt: "2026-05-28T12:05:00.000Z",
          expiresAt: null,
          revokedAt: null,
        },
      },
    });
    const rotated = await makeClient({ bearerToken: "user-token" }).rotateTenantAppClientSecret(
      "tenant/one",
      "web-prod",
    );
    expect(lastCapture?.method).toBe("POST");
    expect(rotated.appSecret).toBe("stw_app_new");

    installMockFetch({
      ok: true,
      data: {
        secret: {
          id: "secret-2",
          tenantId: "tenant/one",
          clientId: "web-prod",
          appId: "tenant/one/web-prod",
          secretPrefix: "stw_app_new...wxyz",
          status: "revoked",
          createdAt: "2026-05-28T12:05:00.000Z",
          updatedAt: "2026-05-28T12:06:00.000Z",
          expiresAt: null,
          revokedAt: "2026-05-28T12:06:00.000Z",
        },
      },
    });
    const revoked = await makeClient({ bearerToken: "user-token" }).revokeTenantAppClientSecret(
      "tenant/one",
      "web-prod",
      "secret-2",
    );
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent("tenant/one")}/app-clients/web-prod/secrets/secret-2`,
    );
    expect(revoked.status).toBe("revoked");
  });

  it("access allowlist helpers use tenant access-allowlist aliases", async () => {
    const allowlist = [
      {
        id: "email_123",
        tenantId: "tenant/one",
        type: "email" as const,
        value: "person@example.com",
        acceptedAt: null,
      },
    ];
    installMockFetch({ ok: true, data: { entries: allowlist } });
    const entries = await makeClient({ bearerToken: "user-token" }).listAccessAllowlistEntries(
      "tenant/one",
    );
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent("tenant/one")}/access-allowlist`,
    );
    expect(entries).toEqual(allowlist);

    installMockFetch({ ok: true, data: { entries: allowlist } });
    await makeClient({ bearerToken: "user-token" }).addAccessAllowlistEntry("tenant/one", {
      type: "email_domain",
      value: "example.com",
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.body).toEqual({
      entries: [{ type: "email_domain", value: "example.com" }],
    });

    installMockFetch({ ok: true, data: { entries: allowlist } });
    await makeClient({ bearerToken: "user-token" }).addAccessAllowlistEntries("tenant/one", [
      { type: "email", value: "person@example.com" },
      { type: "wallet", value: "0x1111111111111111111111111111111111111111" },
      { type: "phone", value: "+15555550123" },
    ]);
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.body).toEqual({
      entries: [
        { type: "email", value: "person@example.com" },
        { type: "wallet", value: "0x1111111111111111111111111111111111111111" },
        { type: "phone", value: "+15555550123" },
      ],
    });

    installMockFetch({ ok: true, data: { entries: [] } });
    await makeClient({ bearerToken: "user-token" }).removeAccessAllowlistEntry("tenant/one", {
      id: "email_123",
    });
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.body).toEqual({ ids: ["email_123"] });

    installMockFetch({ ok: true, data: { entries: [] } });
    await makeClient({ bearerToken: "user-token" }).removeAccessAllowlistEntries("tenant/one", {
      entries: [{ type: "email_domain", value: "example.com" }],
    });
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.body).toEqual({
      entries: [{ type: "email_domain", value: "example.com" }],
    });
  });

  it("policy rule helpers use nested /agents/:id/policies/rules endpoints", async () => {
    installMockFetch({ ok: true, data: { rules: [mockPolicy] } });
    const rules = await makeClient().listPolicyRules("agent-1");
    expect(rules[0].id).toBe("rule-1");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe("https://api.steward.example/agents/agent-1/policies/rules");

    installMockFetch({ ok: true, data: mockPolicy });
    await makeClient().createPolicyRule("agent-1", {
      type: "spending-limit",
      config: { maxPerTx: "1000" },
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/agents/agent-1/policies/rules");
    expect(lastCapture?.body).toEqual({
      type: "spending-limit",
      config: { maxPerTx: "1000" },
    });

    installMockFetch({ ok: true, data: mockPolicy });
    await makeClient().getPolicyRule("agent-1", "rule/one");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/agents/agent-1/policies/rules/${encodeURIComponent("rule/one")}`,
    );

    installMockFetch({ ok: true, data: { ...mockPolicy, enabled: false } });
    await makeClient().updatePolicyRule("agent-1", "rule-1", { enabled: false });
    expect(lastCapture?.method).toBe("PATCH");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/agents/agent-1/policies/rules/rule-1",
    );
    expect(lastCapture?.body).toEqual({ enabled: false });

    installMockFetch({ ok: true, data: mockPolicy });
    await makeClient().deletePolicyRule("agent-1", "rule-1");
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/agents/agent-1/policies/rules/rule-1",
    );
  });

  it("platformUsers.search → GET /platform/tenants/:id/users with query params", async () => {
    installMockFetch({ ok: true, data: { users: [], limit: 10, offset: 5 } });
    await makeClient({ platformKey: "platform-key" }).platformUsers.search("tenant/one", {
      q: "alice",
      walletExternalId: "wallet-ext-1",
      limit: 10,
      offset: 5,
    });
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/platform/tenants/${encodeURIComponent("tenant/one")}/users?q=alice&walletExternalId=wallet-ext-1&limit=10&offset=5`,
    );
  });

  it("platformUsers create and wallet external ID helpers use Privy-style endpoints", async () => {
    const client = makeClient({ platformKey: "platform-key" });

    installMockFetch({
      ok: true,
      data: {
        userId: "user-1",
        isNew: true,
        tenantId: "tenant-1",
        walletExternalId: "wallet-ext-1",
      },
    });
    const created: RootPlatformUserCreateResult = await client.platformUsers.create({
      email: "alice@example.test",
      emailVerified: true,
      tenantId: "tenant-1",
      walletExternalId: "wallet-ext-1",
      customMetadata: { plan: "pro" },
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/platform/users");
    expect(lastCapture?.body).toEqual({
      email: "alice@example.test",
      emailVerified: true,
      tenantId: "tenant-1",
      walletExternalId: "wallet-ext-1",
      customMetadata: { plan: "pro" },
    });
    expect(created.walletExternalId).toBe("wallet-ext-1");

    installMockFetch({
      ok: true,
      data: {
        userId: "user-1",
        tenantId: "tenant-1",
        walletExternalId: "wallet-ext-2",
        field: "walletExternalId",
      },
    });
    const assigned = await client.platformUsers.assignWalletExternalId("user-1", {
      tenantId: "tenant-1",
      walletExternalId: "wallet-ext-2",
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/platform/users/user-1/wallet/external-id",
    );
    expect(lastCapture?.body).toEqual({
      tenantId: "tenant-1",
      walletExternalId: "wallet-ext-2",
    });
    expect(assigned.field).toBe("walletExternalId");

    const identity = {
      userId: "user-1",
      email: "alice@example.com",
      emailVerified: true,
      name: "Alice",
      image: null,
      walletAddress: null,
      walletChain: null,
      customMetadata: {},
      createdAt: "2024-01-01T00:00:00Z",
      updatedAt: "2024-01-02T00:00:00Z",
      tenantIds: ["tenant-1"],
      linkedAccounts: [],
      walletExternalIds: [
        { id: "account-1", tenantId: "tenant-1", walletExternalId: "wallet-ext-2" },
      ],
    };
    installMockFetch({ ok: true, data: { user: identity } });
    const resolved = await client.platformUsers.resolveWalletExternalId({
      tenantId: "tenant-1",
      walletExternalId: "wallet-ext-2",
    });
    expect(lastCapture?.url).toBe("https://api.steward.example/platform/users/wallet/external-id");
    expect(lastCapture?.body).toEqual({
      tenantId: "tenant-1",
      walletExternalId: "wallet-ext-2",
    });
    expect(resolved.user?.createdAt).toBeInstanceOf(Date);
    expect(resolved.user?.walletExternalIds?.[0]?.walletExternalId).toBe("wallet-ext-2");

    installMockFetch({
      ok: true,
      data: {
        userId: "user-2",
        isNew: true,
        tenantId: "tenant-1",
        walletExternalId: "wallet-ext-3",
      },
    });
    const connected: RootPlatformWalletExternalIdConnectOrCreateResult =
      await client.platformUsers.connectOrCreateByWalletExternalId({
        tenantId: "tenant-1",
        walletExternalId: "wallet-ext-3",
        email: "new@example.test",
        emailVerified: true,
      });
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/platform/users/wallet/external-id/connect-or-create",
    );
    expect(lastCapture?.body).toEqual({
      tenantId: "tenant-1",
      walletExternalId: "wallet-ext-3",
      email: "new@example.test",
      emailVerified: true,
    });
    expect(connected.userId).toBe("user-2");
  });

  it("platformUsers.updateMetadata → PATCH metadata endpoint", async () => {
    const user = {
      userId: "user-1",
      tenantId: "tenant-1",
      role: "member",
      joinedAt: "2024-01-01T00:00:00Z",
      email: "alice@example.com",
      emailVerified: true,
      name: "Alice",
      tenantCustomMetadata: { externalId: "crm-1" },
      createdAt: "2024-01-01T00:00:00Z",
      updatedAt: "2024-01-02T00:00:00Z",
    };
    installMockFetch({ ok: true, data: user });
    const result = await makeClient({
      platformKey: "platform-key",
    }).platformUsers.updateMetadata("tenant-1", "user-1", {
      tenantCustomMetadata: { externalId: "crm-1" },
    });
    expect(lastCapture?.method).toBe("PATCH");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/platform/tenants/tenant-1/users/user-1/metadata",
    );
    expect(lastCapture?.body).toEqual({
      tenantCustomMetadata: { externalId: "crm-1" },
    });
    expect(result.createdAt).toBeInstanceOf(Date);
    expect(result.joinedAt).toBeInstanceOf(Date);
  });

  it("platformUsers invitation helpers use tenant invitation endpoints", async () => {
    const invitation = {
      id: "00000000-0000-4000-8000-000000000054",
      tenantId: "tenant-1",
      email: "alice@example.com",
      role: "developer",
      status: "pending",
      invitedByUserId: null,
      acceptedByUserId: null,
      acceptedAt: null,
      revokedAt: null,
      expiresAt: "2026-06-01T00:00:00.000Z",
      createdAt: "2026-05-28T00:00:00.000Z",
      updatedAt: "2026-05-28T00:00:00.000Z",
    };
    const client = makeClient({ platformKey: "platform-key" });

    installMockFetch({ ok: true, data: { invitations: [invitation] } });
    const listed = await client.platformUsers.listInvitations("tenant/one", {
      status: "pending",
      limit: 10,
      offset: 5,
    });
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/platform/tenants/${encodeURIComponent("tenant/one")}/invitations?status=pending&limit=10&offset=5`,
    );
    expect(listed.invitations[0].expiresAt).toBeInstanceOf(Date);

    installMockFetch({ ok: true, data: { invitation, token: "invite-token", emailSent: true } });
    const created = await client.platformUsers.createInvitation("tenant-1", {
      email: "alice@example.com",
      role: "developer",
      expiresInSeconds: 3600,
      sendEmail: true,
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/platform/tenants/tenant-1/invitations",
    );
    expect(lastCapture?.body).toEqual({
      email: "alice@example.com",
      role: "developer",
      expiresInSeconds: 3600,
      sendEmail: true,
    });
    expect(created.token).toBe("invite-token");
    expect(created.emailSent).toBe(true);
    expect(created.invitation.createdAt).toBeInstanceOf(Date);

    installMockFetch({ ok: true, data: {} });
    await client.platformUsers.revokeInvitation("tenant-1", invitation.id);
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/platform/tenants/tenant-1/invitations/${invitation.id}`,
    );
  });

  it("platformUsers.get returns the tenant-scoped user shape", async () => {
    installMockFetch({
      ok: true,
      data: {
        userId: "user-1",
        tenantId: "tenant-1",
        role: "member",
        joinedAt: "2024-01-01T00:00:00Z",
        email: "alice@example.com",
        emailVerified: true,
        name: "Alice",
        tenantCustomMetadata: { externalId: "crm-1" },
        createdAt: "2024-01-01T00:00:00Z",
        updatedAt: "2024-01-02T00:00:00Z",
      },
    });

    const result = await makeClient({
      platformKey: "platform-key",
    }).platformUsers.get("tenant-1", "user-1");

    expect(lastCapture?.url).toBe(
      "https://api.steward.example/platform/tenants/tenant-1/users/user-1",
    );
    expect(result.createdAt).toBeInstanceOf(Date);
    expect("linkedAccounts" in result).toBe(false);
  });

  it("tenant user helpers use user-authenticated team directory routes", async () => {
    const user = {
      userId: "user-1",
      tenantId: "tenant-1",
      role: "viewer",
      joinedAt: "2024-01-01T00:00:00Z",
      email: "alice@example.com",
      emailVerified: true,
      name: "Alice",
      tenantCustomMetadata: { team: "eng" },
      deactivatedAt: null,
      createdAt: "2024-01-01T00:00:00Z",
      updatedAt: "2024-01-02T00:00:00Z",
    };
    const client = makeClient({ bearerToken: "user-token" });

    installMockFetch({ ok: true, data: { users: [user], limit: 10, offset: 5 } });
    const listed = await client.listTenantUsers("tenant/one", {
      q: "alice",
      walletExternalId: "wallet-ext-1",
      limit: 10,
      offset: 5,
    });
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/user/me/tenants/${encodeURIComponent("tenant/one")}/users?q=alice&walletExternalId=wallet-ext-1&limit=10&offset=5`,
    );
    expect(listed.users[0].joinedAt).toBeInstanceOf(Date);

    installMockFetch({
      ok: true,
      data: {
        tenantId: "tenant/one",
        policyEnabled: true,
        violations: [
          {
            userId: "user-1",
            email: "alice@example.com",
            name: "Alice",
            role: "member",
            walletCount: 2,
            wallets: [
              {
                accountId: "account-1",
                provider: "wallet:ethereum",
                providerAccountId: "0x1111111111111111111111111111111111111111",
              },
              {
                accountId: "account-2",
                provider: "wallet:solana",
                providerAccountId: "So11111111111111111111111111111111111111112",
              },
            ],
          },
        ],
        total: 1,
        limit: 25,
        offset: 5,
      },
    });
    const walletPolicyReport = await client.getTenantWalletPolicyViolations("tenant/one", {
      limit: 25,
      offset: 5,
    });
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/user/me/tenants/${encodeURIComponent("tenant/one")}/users/wallet-policy/violations?limit=25&offset=5`,
    );
    expect(walletPolicyReport.policyEnabled).toBe(true);
    expect(walletPolicyReport.violations[0]?.wallets[0]?.provider).toBe("wallet:ethereum");

    installMockFetch({
      ok: true,
      data: {
        deleted: true,
        accountId: "wallet-account-1",
        provider: "wallet:ethereum",
        providerAccountId: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        issuedBefore: 123,
      },
    });
    const remediation = await client.remediateTenantWalletPolicyViolation(
      "tenant/one",
      "user/one",
      "wallet-account/1",
    );
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/user/me/tenants/${encodeURIComponent("tenant/one")}/users/${encodeURIComponent("user/one")}/wallet-policy/wallets/${encodeURIComponent("wallet-account/1")}`,
    );
    expect(remediation.deleted).toBe(true);
    expect(remediation.provider).toBe("wallet:ethereum");

    installMockFetch({
      ok: true,
      data: {
        tenantId: "tenant/one",
        succeeded: 1,
        failed: 1,
        results: [
          {
            ok: true,
            targetUserId: "user-1",
            deleted: true,
            accountId: "wallet-account-1",
            provider: "wallet:solana",
            providerAccountId: "So11111111111111111111111111111111111111112",
            issuedBefore: 124,
          },
          {
            ok: false,
            targetUserId: "user-2",
            accountId: "wallet-account-2",
            status: 409,
            error: "Cannot unlink the user's last login method",
          },
        ],
      },
    });
    const bulkRemediation = await client.bulkRemediateTenantWalletPolicyViolations("tenant/one", [
      { userId: "user-1", accountId: "wallet-account-1" },
      { userId: "user-2", accountId: "wallet-account-2" },
    ]);
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/user/me/tenants/${encodeURIComponent("tenant/one")}/users/wallet-policy/remediations`,
    );
    expect(lastCapture?.body).toEqual({
      wallets: [
        { userId: "user-1", accountId: "wallet-account-1" },
        { userId: "user-2", accountId: "wallet-account-2" },
      ],
    });
    expect(bulkRemediation.succeeded).toBe(1);
    expect(bulkRemediation.results[0]?.ok).toBe(true);
    expect(bulkRemediation.results[1]).toMatchObject({ ok: false, status: 409 });

    installTextMockFetch("user_id,email\nuser-1,alice@example.com\n");
    const csv = await client.exportTenantUsersCsv("tenant/one", { q: "alice", limit: 10 });
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/user/me/tenants/${encodeURIComponent("tenant/one")}/users/export?q=alice&limit=10`,
    );
    expect(csv).toContain("alice@example.com");

    installMockFetch({ ok: true, data: user });
    await client.getTenantUser("tenant-1", "user-1");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/user/me/tenants/tenant-1/users/user-1",
    );

    installMockFetch({
      ok: true,
      data: {
        events: [
          {
            id: 1,
            seq: 1,
            action: "tenant.member.role.update",
            actorType: "user",
            actorId: "admin-1",
            resourceType: "user",
            resourceId: "user-1",
            metadata: {},
            createdAt: "2024-01-03T00:00:00Z",
          },
        ],
        limit: 10,
        offset: 0,
        total: 1,
      },
    });
    const events = await client.listTenantUserEvents("tenant-1", "user-1", { limit: 10 });
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/user/me/tenants/tenant-1/users/user-1/events?limit=10",
    );
    expect(events.events[0].createdAt).toBeInstanceOf(Date);

    installMockFetch({ ok: true, data: { ...user, role: "developer" } });
    const updated = await client.updateTenantUserRole("tenant-1", "user-1", "developer");
    expect(lastCapture?.method).toBe("PATCH");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/user/me/tenants/tenant-1/users/user-1/role",
    );
    expect(lastCapture?.body).toEqual({ role: "developer" });
    expect(updated.role).toBe("developer");
    expect(updated.updatedAt).toBeInstanceOf(Date);

    installMockFetch({ ok: true, data: { ...user, tenantCustomMetadata: { team: "ops" } } });
    const metadataUpdated = await client.updateTenantUserMetadata("tenant-1", "user-1", {
      team: "ops",
    });
    expect(lastCapture?.method).toBe("PATCH");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/user/me/tenants/tenant-1/users/user-1/metadata",
    );
    expect(lastCapture?.body).toEqual({ tenantCustomMetadata: { team: "ops" } });
    expect(metadataUpdated.tenantCustomMetadata).toEqual({ team: "ops" });

    installMockFetch({
      ok: true,
      data: { ...user, deactivatedAt: "2024-01-03T00:00:00Z" },
    });
    const deactivated = await client.setTenantUserDeactivated("tenant-1", "user-1");
    expect(lastCapture?.method).toBe("PATCH");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/user/me/tenants/tenant-1/users/user-1/deactivate",
    );
    expect(lastCapture?.body).toEqual({ deactivated: true });
    expect(deactivated.deactivatedAt).toBeInstanceOf(Date);

    installMockFetch({ ok: true, data: {} });
    await client.removeTenantUser("tenant-1", "user-1");
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/user/me/tenants/tenant-1/users/user-1",
    );
  });

  it("platformUsers.linkAccount and unlinkAccount use linked account endpoints", async () => {
    installMockFetch({
      ok: true,
      data: {
        id: "account-1",
        provider: "google",
        providerAccountId: "google-1",
        expiresAt: null,
        isNew: true,
      },
    });
    await makeClient({ platformKey: "platform-key" }).platformUsers.linkAccount("user-1", {
      provider: "google",
      providerAccountId: "google-1",
      tenantId: "tenant-1",
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/platform/users/user-1/accounts");
    expect(lastCapture?.body).toEqual({
      provider: "google",
      providerAccountId: "google-1",
      tenantId: "tenant-1",
    });

    installMockFetch({ ok: true });
    await makeClient({
      platformKey: "platform-key",
    }).platformUsers.unlinkAccount("user-1", "google", "google-1", {
      force: true,
    });
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/platform/users/user-1/accounts/google/google-1?force=true",
    );

    installMockFetch({
      ok: true,
      data: {
        id: "account-1",
        provider: "google",
        providerAccountId: "google-1",
        expiresAt: null,
        fromUserId: "user-1",
        toUserId: "user-2",
      },
    });
    const transfer = await makeClient({
      platformKey: "platform-key",
    }).platformUsers.transferAccount("user-1", "google", "google-1", {
      toUserId: "user-2",
      force: true,
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/platform/users/user-1/accounts/google/google-1/transfer",
    );
    expect(lastCapture?.body).toEqual({ toUserId: "user-2", force: true });
    expect(transfer.toUserId).toBe("user-2");
  });

  it("platformUsers.getIdentity and lookup use global identity endpoints", async () => {
    const identity = {
      userId: "user-1",
      email: "alice@example.com",
      emailVerified: true,
      name: "Alice",
      image: null,
      walletAddress: "0xabc",
      walletChain: "ethereum",
      customMetadata: { plan: "pro" },
      createdAt: "2024-01-01T00:00:00Z",
      updatedAt: "2024-01-02T00:00:00Z",
      tenantIds: ["tenant-1"],
      linkedAccounts: [
        {
          id: "acct-1",
          provider: "google",
          providerAccountId: "google-1",
          expiresAt: null,
        },
      ],
    };

    installMockFetch({ ok: true, data: identity });
    const result = await makeClient({
      platformKey: "platform-key",
    }).platformUsers.getIdentity("user-1");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe("https://api.steward.example/platform/users/user-1");
    expect(result.createdAt).toBeInstanceOf(Date);

    installMockFetch({ ok: true, data: { user: identity } });
    const lookup = await makeClient({
      platformKey: "platform-key",
    }).platformUsers.lookup({
      provider: "google",
      providerAccountId: "google-1",
      tenantId: "tenant-1",
    });
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/platform/users/lookup?provider=google&providerAccountId=google-1&tenantId=tenant-1",
    );
    expect(lookup.user?.updatedAt).toBeInstanceOf(Date);

    installMockFetch({
      ok: true,
      data: { ...identity, customMetadata: { plan: "enterprise" } },
    });
    const updated = await makeClient({
      platformKey: "platform-key",
    }).platformUsers.updateCustomMetadata("user-1", { plan: "enterprise" });
    expect(lastCapture?.method).toBe("PATCH");
    expect(lastCapture?.url).toBe("https://api.steward.example/platform/users/user-1/metadata");
    expect(lastCapture?.body).toEqual({
      customMetadata: { plan: "enterprise" },
    });
    expect(updated.customMetadata).toEqual({ plan: "enterprise" });
    expect(updated.createdAt).toBeInstanceOf(Date);

    installMockFetch({ ok: true, data: { user: null } });
    await makeClient({ platformKey: "platform-key" }).platformUsers.lookup({
      phone: "+14155550101",
      smartWalletId: "smart-wallet-1",
      customAuthId: "custom-auth-1",
    });
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/platform/users/lookup?phone=%2B14155550101&smartWalletId=smart-wallet-1&customAuthId=custom-auth-1",
    );
  });

  it("platformUsers lookup aliases delegate to provider-specific lookup params", async () => {
    installMockFetch({ ok: true, data: { user: null } });
    await makeClient({ platformKey: "platform-key" }).platformUsers.getUserByEmailAddress(
      "alice@example.test",
      { tenantId: "tenant-1" },
    );
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/platform/users/lookup?email=alice%40example.test&tenantId=tenant-1",
    );

    installMockFetch({ ok: true, data: { user: null } });
    await makeClient({ platformKey: "platform-key" }).platformUsers.getUserByWalletAddress(
      "0x1111111111111111111111111111111111111111",
    );
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/platform/users/lookup?walletAddress=0x1111111111111111111111111111111111111111",
    );

    installMockFetch({ ok: true, data: { user: null } });
    await makeClient({ platformKey: "platform-key" }).platformUsers.getUserByWalletExternalId(
      "wallet-ext-1",
      { tenantId: "tenant-1" },
    );
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/platform/users/lookup?walletExternalId=wallet-ext-1&tenantId=tenant-1",
    );

    installMockFetch({ ok: true, data: { user: null } });
    await makeClient({ platformKey: "platform-key" }).platformUsers.getUserByGithubUsername(
      "octocat",
    );
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/platform/users/lookup?provider=github&providerAccountId=octocat",
    );
  });

  it("platformUsers.deactivate and delete use global user lifecycle endpoints", async () => {
    installMockFetch({
      ok: true,
      data: { userId: "user-1", deactivatedAt: "2024-01-03T00:00:00Z" },
    });
    const deactivated = await makeClient({
      platformKey: "platform-key",
    }).platformUsers.deactivate("user-1");
    expect(lastCapture?.method).toBe("PATCH");
    expect(lastCapture?.url).toBe("https://api.steward.example/platform/users/user-1/deactivate");
    expect(lastCapture?.body).toEqual({ deactivated: true });
    expect(deactivated.deactivatedAt).toBeInstanceOf(Date);

    installMockFetch({ ok: true, data: { userId: "user-1", deleted: true } });
    const deleted = await makeClient({
      platformKey: "platform-key",
    }).platformUsers.delete("user-1");
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.url).toBe("https://api.steward.example/platform/users/user-1");
    expect(deleted).toEqual({ userId: "user-1", deleted: true });
  });

  it("exportAgentKey preserves Bitcoin export metadata", async () => {
    installMockFetch({
      ok: true,
      data: {
        bitcoin: [
          {
            privateKey: "0x" + "aa".repeat(32),
            address: "tb1q9x5p7m6d3l0q8s2e4r6t8y0u2i4o6p8a0s2d4f",
            venue: "bitcoin:testnet:p2wpkh:0:0:0",
            purpose: null,
            metadata: {
              bitcoin: {
                network: "testnet",
                addressType: "p2wpkh",
                path: "m/84'/1'/0'/0/0",
                publicKey: "0x" + "02".repeat(33),
                account: 0,
                change: 0,
                index: 0,
                caip2: "bip122:000000000933ea01ad0ee984209779ba",
              },
            },
          },
        ],
        warning: "This key controls real funds. Store securely.",
      },
    });

    const exported = await makeClient({ bearerToken: "session-token" }).exportAgentKey("agent/1");
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/vault/${encodeURIComponent("agent/1")}/export`,
    );
    expect(exported.bitcoin?.[0]?.metadata.bitcoin?.network).toBe("testnet");
    expect(exported.bitcoin?.[0]?.privateKey).toStartWith("0x");
  });

  it("encrypted agent key import helpers use init and submit envelope routes", async () => {
    installMockFetch({
      ok: true,
      data: {
        importSessionId: "wimp_test",
        publicKey: "server-public-key",
        algorithm: "X25519-HKDF-SHA256-AES-256-GCM",
        expiresAt: "2026-06-05T12:00:00.000Z",
        aad: {
          importSessionId: "wimp_test",
          tenantId: "tenant-1",
          agentId: "agent/1",
          chain: "evm",
        },
      },
    });

    const init = await makeClient({
      bearerToken: "session-token",
    }).initializeEncryptedAgentKeyImport("agent/1", "evm");
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/vault/agent%2F1/import/init");
    expect(lastCapture?.body).toEqual({ chain: "evm" });
    expect(init.algorithm).toBe("X25519-HKDF-SHA256-AES-256-GCM");

    installMockFetch({
      ok: true,
      data: { agentId: "agent/1", walletAddress: "0xabc", chain: "evm" },
    });
    const submitted = await makeClient({
      bearerToken: "session-token",
    }).submitEncryptedAgentKeyImport("agent/1", {
      importSessionId: "wimp_test",
      ephemeralPublicKey: "client-public-key",
      iv: "iv",
      ciphertext: "ciphertext",
      tag: "tag",
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/vault/agent%2F1/import/submit");
    expect(lastCapture?.body).toEqual({
      importSessionId: "wimp_test",
      ephemeralPublicKey: "client-public-key",
      iv: "iv",
      ciphertext: "ciphertext",
      tag: "tag",
    });
    expect(JSON.stringify(lastCapture?.body)).not.toContain("privateKey");
    expect(submitted.walletAddress).toBe("0xabc");
  });

  it("encrypted user wallet key import helpers use user import envelope routes", async () => {
    installMockFetch({
      ok: true,
      data: {
        importSessionId: "uwimp_test",
        publicKey: "server-public-key",
        algorithm: "X25519-HKDF-SHA256-AES-256-GCM",
        expiresAt: "2026-06-05T12:00:00.000Z",
        aad: {
          importSessionId: "uwimp_test",
          tenantId: "personal-user-1",
          userId: "user-1",
          agentId: "user-wallet-user-1-2",
          chain: "evm",
          walletIndex: 2,
          appClientId: "native-ios",
        },
      },
    });

    const init = await makeClient({
      bearerToken: "session-token",
    }).initializeEncryptedUserWalletKeyImport("evm", { walletIndex: 2 });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/wallet/import/init");
    expect(lastCapture?.body).toEqual({ chain: "evm", walletIndex: 2 });
    expect(init.aad.walletIndex).toBe(2);

    installMockFetch({
      ok: true,
      data: {
        agentId: "user-wallet-user-1-2",
        walletAddress: "0xabc",
        chain: "evm",
        walletIndex: 2,
        imported: true,
      },
    });
    const submitted = await makeClient({
      bearerToken: "session-token",
    }).submitEncryptedUserWalletKeyImport({
      importSessionId: "uwimp_test",
      ephemeralPublicKey: "client-public-key",
      iv: "iv",
      ciphertext: "ciphertext",
      tag: "tag",
      walletIndex: 2,
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/user/me/wallet/import/submit");
    expect(lastCapture?.body).toEqual({
      importSessionId: "uwimp_test",
      ephemeralPublicKey: "client-public-key",
      iv: "iv",
      ciphertext: "ciphertext",
      tag: "tag",
      walletIndex: 2,
    });
    expect(JSON.stringify(lastCapture?.body)).not.toContain("privateKey");
    expect(submitted.imported).toBe(true);
  });

  it("accounts helpers use digital asset account resource endpoints", async () => {
    const account = {
      id: "acct-1",
      tenantId: "tenant-1",
      displayName: "Treasury",
      display_name: "Treasury",
      metadata: { desk: "ops" },
      ownerUserIds: ["11111111-1111-4111-8111-111111111111"],
      owner_user_ids: ["11111111-1111-4111-8111-111111111111"],
      additionalSignerIds: ["22222222-2222-4222-8222-222222222222"],
      additional_signer_ids: ["22222222-2222-4222-8222-222222222222"],
      signerPolicyIds: ["policy_tx_review"],
      signer_policy_ids: ["policy_tx_review"],
      walletIds: ["agent-wallet-1"],
      wallet_ids: ["agent-wallet-1"],
      wallets: [
        {
          id: "agent-wallet-1",
          walletId: "agent-wallet-1",
          membershipId: "00000000-0000-4000-8000-000000000001",
          name: "Treasury EVM",
          chainType: "ethereum",
          chainFamily: "evm",
          address: "0x1111111111111111111111111111111111111111",
          purpose: "primary",
          venue: null,
          createdAt: "2024-01-01T00:00:00Z",
        },
      ],
      createdAt: "2024-01-01T00:00:00Z",
      created_at: "2024-01-01T00:00:00Z",
      updatedAt: "2024-01-02T00:00:00Z",
      updated_at: "2024-01-02T00:00:00Z",
    };
    const client = makeClient({ apiKey: "tenant-key" });

    const createInput: RootDigitalAssetAccountMutationInput = {
      id: "acct-1",
      display_name: "Treasury",
      metadata: { desk: "ops" },
      owner_user_ids: ["11111111-1111-4111-8111-111111111111"],
      additional_signer_ids: ["22222222-2222-4222-8222-222222222222"],
      signer_policy_ids: ["policy_tx_review"],
      wallet_ids: ["agent-wallet-1"],
      user_wallet_ids: ["user-wallet-1"],
      userWalletIds: ["user-wallet-2"],
      wallets_configuration: [{ chain_type: "ethereum", name: "Treasury EVM" }],
    };
    installMockFetch({ ok: true, data: account }, 201);
    const created: RootDigitalAssetAccount = await client.accounts.create(createInput);
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/accounts");
    expect(lastCapture?.body).toEqual(createInput);
    expect(created.createdAt).toBeInstanceOf(Date);
    expect(created.ownerUserIds).toEqual(["11111111-1111-4111-8111-111111111111"]);
    expect(created.additionalSignerIds).toEqual(["22222222-2222-4222-8222-222222222222"]);
    expect(created.signerPolicyIds).toEqual(["policy_tx_review"]);
    expect(created.wallets[0].createdAt).toBeInstanceOf(Date);

    installMockFetch({ ok: true, data: { accounts: [account] } });
    const listed = await client.accounts.list();
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe("https://api.steward.example/accounts");
    expect(listed.accounts[0].updatedAt).toBeInstanceOf(Date);

    installMockFetch({ ok: true, data: account });
    const fetched = await client.accounts.get("acct/1");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/accounts/${encodeURIComponent("acct/1")}`,
    );
    expect(fetched.id).toBe("acct-1");

    installMockFetch({
      ok: true,
      data: { id: "acct-1", accountId: "acct-1", account_id: "acct-1", wallets: account.wallets },
    });
    const balance = await client.accounts.getBalance("acct-1");
    expect(lastCapture?.url).toBe("https://api.steward.example/accounts/acct-1/balance");
    expect(balance.wallets[0].createdAt).toBeInstanceOf(Date);

    installMockFetch({ ok: true, data: { ...account, displayName: "Ops Treasury" } });
    const updated = await client.accounts.update("acct-1", { displayName: "Ops Treasury" });
    expect(lastCapture?.method).toBe("PATCH");
    expect(lastCapture?.url).toBe("https://api.steward.example/accounts/acct-1");
    expect(lastCapture?.body).toEqual({ displayName: "Ops Treasury" });
    expect(updated.displayName).toBe("Ops Treasury");

    installMockFetch({ ok: true, data: { id: "acct-1", deleted: true } });
    const deleted = await client.accounts.delete("acct-1");
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.url).toBe("https://api.steward.example/accounts/acct-1");
    expect(deleted.deleted).toBe(true);

    const aggregation = {
      id: "acct-agg-1",
      accountId: "acct-1",
      account_id: "acct-1",
      tenantId: "tenant-1",
      displayName: "Daily snapshot",
      display_name: "Daily snapshot",
      walletIds: ["agent-wallet-1"],
      wallet_ids: ["agent-wallet-1"],
      chainFamilies: ["evm"],
      chain_families: ["evm"],
      metadata: { cadence: "daily" },
      createdAt: "2024-01-03T00:00:00Z",
      created_at: "2024-01-03T00:00:00Z",
      updatedAt: "2024-01-04T00:00:00Z",
      updated_at: "2024-01-04T00:00:00Z",
    };

    installMockFetch({ ok: true, data: { aggregations: [aggregation] } });
    const aggregations = await client.accounts.listAggregations("acct-1");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe("https://api.steward.example/accounts/acct-1/aggregations");
    expect(aggregations.aggregations[0].createdAt).toBeInstanceOf(Date);

    installMockFetch({ ok: true, data: aggregation }, 201);
    const createdAggregation: RootDigitalAssetAccountAggregation =
      await client.accounts.createAggregation("acct-1", {
        id: "acct-agg-1",
        display_name: "Daily snapshot",
        metadata: { cadence: "daily" },
      });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/accounts/acct-1/aggregations");
    expect(lastCapture?.body).toEqual({
      id: "acct-agg-1",
      display_name: "Daily snapshot",
      metadata: { cadence: "daily" },
    });
    expect(createdAggregation.updatedAt).toBeInstanceOf(Date);

    installMockFetch({ ok: true, data: aggregation });
    const fetchedAggregation = await client.accounts.getAggregation("acct/1", "agg/1");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/accounts/${encodeURIComponent("acct/1")}/aggregations/${encodeURIComponent("agg/1")}`,
    );
    expect(fetchedAggregation.id).toBe("acct-agg-1");

    installMockFetch({ ok: true, data: { id: "acct-agg-1", deleted: true } });
    const deletedAggregation = await client.accounts.deleteAggregation("acct-1", "acct-agg-1");
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/accounts/acct-1/aggregations/acct-agg-1",
    );
    expect(deletedAggregation.deleted).toBe(true);
  });

  it("platformTestAccounts manage tenant test credentials", async () => {
    installMockFetch({
      ok: true,
      data: {
        testAccount: {
          enabled: true,
          email: "test-123456@steward.test",
          phone: "+15555551234",
          otp: "123456",
        },
      },
    });
    const enabled = await makeClient({
      platformKey: "platform-key",
    }).platformTestAccounts.enable("tenant-1");
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/platform/tenants/tenant-1/test-account",
    );
    expect(enabled.otp).toBe("123456");

    installMockFetch({ ok: true, data: { testAccount: { enabled: false } } });
    await makeClient({
      platformKey: "platform-key",
    }).platformTestAccounts.disable("tenant-1");
    expect(lastCapture?.method).toBe("DELETE");
  });

  it("tenant OIDC provider helpers use tenant config endpoints", async () => {
    const provider = {
      id: "auth0-prod",
      enabled: true,
      issuer: "https://tenant.example.com",
      audience: ["steward-api"],
      jwksUri: "https://tenant.example.com/.well-known/jwks.json",
      allowedAlgs: ["RS256" as const],
    };

    installMockFetch({ ok: true, data: { providers: [provider] } });
    const providers = await makeClient({
      bearerToken: "session-token",
    }).getTenantOidcProviders("tenant/one");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent("tenant/one")}/oidc-providers`,
    );
    expect(providers).toEqual([provider]);

    installMockFetch({ ok: true, data: { providers: [provider] } });
    await makeClient({
      bearerToken: "session-token",
    }).updateTenantOidcProviders("tenant/one", [provider]);
    expect(lastCapture?.method).toBe("PUT");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent("tenant/one")}/oidc-providers`,
    );
    expect(lastCapture?.body).toEqual({ providers: [provider] });
  });

  it("tenant SSO domain helpers use discovery and tenant config endpoints", async () => {
    const domain = {
      id: "domain-1",
      tenantId: "tenant-1",
      domain: "example.com",
      verificationToken: "steward-sso-token",
      status: "pending",
      ssoRequired: true,
      verifiedAt: null,
      createdAt: "2026-05-28T12:00:00.000Z",
      updatedAt: "2026-05-28T12:00:00.000Z",
    };

    installMockFetch({
      ok: true,
      data: { domain: "example.com", tenantId: "tenant-1", ssoRequired: true, available: true },
    });
    const discovered = await makeClient().discoverSso("admin@example.com");
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/auth/sso/discover");
    expect(lastCapture?.body).toEqual({ email: "admin@example.com" });
    expect(discovered.available).toBe(true);

    installMockFetch({ ok: true, data: { domains: [domain] } });
    await makeClient({ bearerToken: "session-token" }).listTenantSsoDomains("tenant/one");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent("tenant/one")}/sso-domains`,
    );

    installMockFetch({ ok: true, data: { domain } });
    await makeClient({ bearerToken: "session-token" }).createTenantSsoDomain("tenant/one", {
      domain: "example.com",
      ssoRequired: true,
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.body).toEqual({ domain: "example.com", ssoRequired: true });

    installMockFetch({ ok: true, data: { domain: { ...domain, status: "verified" } } });
    await makeClient({ bearerToken: "session-token" }).verifyTenantSsoDomain(
      "tenant/one",
      "example.com",
    );
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent("tenant/one")}/sso-domains/example.com/verify`,
    );

    installMockFetch({ ok: true, data: { deleted: true } });
    await makeClient({ bearerToken: "session-token" }).deleteTenantSsoDomain(
      "tenant/one",
      "example.com",
    );
    expect(lastCapture?.method).toBe("DELETE");
  });

  it("tenant auth abuse helpers use tenant config endpoints", async () => {
    const authAbuseConfig = {
      loginMethods: {
        email: false,
        sms: true,
        oauth: { google: false },
      },
      captcha: {
        enabled: true,
        provider: "turnstile" as const,
        siteKey: "site-key",
        requiredFor: ["email_otp" as const],
      },
    };

    installMockFetch({ ok: true, data: { authAbuseConfig } });
    const loaded = await makeClient({
      bearerToken: "session-token",
    }).getTenantAuthAbuseConfig("tenant/one");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent("tenant/one")}/auth-abuse-config`,
    );
    expect(loaded).toEqual(authAbuseConfig);

    installMockFetch({ ok: true, data: { authAbuseConfig } });
    await makeClient({
      bearerToken: "session-token",
    }).updateTenantAuthAbuseConfig("tenant/one", authAbuseConfig);
    expect(lastCapture?.method).toBe("PUT");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent("tenant/one")}/auth-abuse-config`,
    );
    expect(lastCapture?.body).toEqual({ authAbuseConfig });
  });

  it("tenant gas sponsorship helpers use tenant config endpoints", async () => {
    const gasSponsorshipConfig = {
      enabled: true,
      provider: "mock" as const,
      mode: "erc4337" as const,
      allowedChainIds: [8453],
      maxPerTxUsd: 1,
      requireSimulation: true,
    };

    installMockFetch({ ok: true, data: { gasSponsorshipConfig } });
    const loaded = await makeClient({
      bearerToken: "session-token",
    }).getTenantGasSponsorshipConfig("tenant/one");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent("tenant/one")}/gas-sponsorship`,
    );
    expect(loaded).toEqual(gasSponsorshipConfig);

    installMockFetch({ ok: true, data: { gasSponsorshipConfig } });
    await makeClient({
      bearerToken: "session-token",
    }).updateTenantGasSponsorshipConfig("tenant/one", gasSponsorshipConfig);
    expect(lastCapture?.method).toBe("PATCH");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent("tenant/one")}/gas-sponsorship`,
    );
    expect(lastCapture?.body).toEqual({ gasSponsorshipConfig });
  });

  it("tenant security checklist helper uses the tenant config endpoint", async () => {
    const checklist = {
      tenantId: "tenant/one",
      generatedAt: "2026-05-29T00:00:00.000Z",
      summary: { pass: 2, warning: 1, fail: 0 },
      items: [
        {
          id: "api-security-headers",
          label: "API security headers",
          status: "pass" as const,
          description: "Headers are configured.",
        },
      ],
    };

    installMockFetch({ ok: true, data: checklist });
    const loaded = await makeClient({
      bearerToken: "session-token",
    }).getTenantSecurityChecklist("tenant/one");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent("tenant/one")}/security-checklist`,
    );
    expect(loaded).toEqual(checklist);
  });

  it("tenant idempotency metrics helper uses the tenant config endpoint", async () => {
    const metrics = {
      tenantId: "tenant/one",
      generatedAt: "2026-05-30T00:00:00.000Z",
      windowStartedAt: "2026-05-30T00:00:00.000Z",
      lastSeenAt: "2026-05-30T00:00:01.000Z",
      ttlMs: 86_400_000,
      counters: {
        observed: 3,
        reserved: 1,
        completed: 1,
        replayed: 1,
        conflicts: 1,
        inFlightConflicts: 0,
        suppressedAuthResponses: 0,
        invalidKeys: 0,
        storeErrors: 0,
        skippedUnsafeContext: 0,
        releasedOnError: 0,
      },
    };

    installMockFetch({ ok: true, data: metrics });
    const loaded = await makeClient({
      bearerToken: "session-token",
    }).getTenantIdempotencyMetrics("tenant/one");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent("tenant/one")}/idempotency-metrics`,
    );
    expect(loaded).toEqual(metrics);
  });

  it("tenant request signing key helpers use tenant endpoints", async () => {
    const key = {
      id: "key-1",
      tenantId: "tenant/one",
      name: "Production signing key",
      secretPrefix: "stw_sig_1234...abcd",
      status: "active" as const,
      createdAt: "2026-05-29T00:00:00.000Z",
      updatedAt: "2026-05-29T00:00:00.000Z",
    };

    installMockFetch({ ok: true, data: { keys: [key] } });
    await makeClient({ bearerToken: "session-token" }).listTenantRequestSigningKeys("tenant/one");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent("tenant/one")}/request-signing-keys`,
    );

    installMockFetch({ ok: true, data: { key, signingSecret: "stw_sig_secret" } });
    const rotated = await makeClient({
      bearerToken: "session-token",
    }).rotateTenantRequestSigningKey("tenant/one", { name: "Production signing key" });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.body).toEqual({ name: "Production signing key" });
    expect(rotated.signingSecret).toBe("stw_sig_secret");

    installMockFetch({ ok: true, data: { key: { ...key, status: "revoked" } } });
    await makeClient({ bearerToken: "session-token" }).revokeTenantRequestSigningKey(
      "tenant/one",
      "key-1",
    );
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.url).toBe(
      `https://api.steward.example/tenants/${encodeURIComponent(
        "tenant/one",
      )}/request-signing-keys/${encodeURIComponent("key-1")}`,
    );
  });

  it("platform gas spend helper uses Privy-compatible query params", async () => {
    installMockFetch({
      ok: true,
      data: {
        currency: "USD",
        reservedUsd: "1.25",
        actualUsd: "1.00",
        count: 1,
        entries: [
          {
            id: "event-1",
            tenantId: "tenant/one",
            agentId: "agent-1",
            chainFamily: "evm",
            chainId: 8453,
            provider: "mock",
            mode: "erc4337",
            status: "submitted",
            reservedUsd: "1.25",
            actualUsd: "1.00",
            createdAt: "2026-05-28T00:00:00.000Z",
            updatedAt: "2026-05-28T00:00:00.000Z",
          },
        ],
      },
    });

    const spend = await makeClient({
      platformKey: "platform-key",
    }).platformApps.getGasSpend({
      tenantId: "tenant/one",
      walletIds: ["agent-1", "agent-2"],
      walletExternalIds: ["external-1", "external-2"],
      startTimestamp: 1_764_195_200,
      endTimestamp: 1_764_281_600,
    });

    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.headers["x-steward-platform-key"]).toBe("platform-key");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/platform/apps/gas_spend?tenant_id=tenant%2Fone&wallet_ids=agent-1%2Cagent-2&wallet_external_ids=external-1%2Cexternal-2&start_timestamp=1764195200&end_timestamp=1764281600",
    );
    expect(spend.reservedUsd).toBe("1.25");
    expect(spend.entries[0]?.agentId).toBe("agent-1");
  });

  it("setPolicies → PUT /agents/:id/policies", async () => {
    installMockFetch({ ok: true, data: null });
    await makeClient().setPolicies("agent-1", [mockPolicy]);
    expect(lastCapture?.method).toBe("PUT");
    expect(lastCapture?.url).toBe("https://api.steward.example/agents/agent-1/policies");
    expect(lastCapture?.body).toEqual([mockPolicy]);
  });

  it("getHistory → GET /vault/:id/history", async () => {
    installMockFetch({ ok: true, data: [] });
    await makeClient().getHistory("agent-1");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/vault/agent-1/history?limit=200&offset=0",
    );
  });

  it("listTransactions and getTransaction use first-class transaction endpoints", async () => {
    const tx = {
      id: "tx-1",
      agentId: "agent-1",
      status: "broadcast",
      request: {
        agentId: "agent-1",
        tenantId: "",
        to: "0x1234567890123456789012345678901234567890",
        value: "42",
        chainId: 8453,
      },
      actionType: "transfer",
      actionPayload: { type: "transfer" },
      txHash: "0xfeedface",
      policyResults: [],
      createdAt: "2026-05-25T00:00:00.000Z",
    };

    installMockFetch({
      ok: true,
      data: { transactions: [tx], limit: 5, offset: 2 },
    });
    const list = await makeClient().listTransactions("agent-1", {
      status: "broadcast",
      actionType: "transfer",
      referenceId: "customer-ref-1",
      limit: 5,
      offset: 2,
    });
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/vault/agent-1/transactions?status=broadcast&actionType=transfer&referenceId=customer-ref-1&limit=5&offset=2",
    );
    expect(list.transactions[0].createdAt).toBeInstanceOf(Date);
    expect(list.transactions[0].actionType).toBe("transfer");

    installMockFetch({ ok: true, data: tx });
    const fetched = await makeClient().getTransaction("agent-1", "tx-1");
    expect(lastCapture?.url).toBe("https://api.steward.example/vault/agent-1/transactions/tx-1");
    expect(fetched.createdAt).toBeInstanceOf(Date);
    expect(fetched.txHash).toBe("0xfeedface");

    installMockFetch({
      ok: true,
      data: {
        ...tx,
        status: "confirmed",
        confirmedAt: "2026-05-25T00:01:00.000Z",
      },
    });
    const updated = await makeClient().updateTransactionLifecycle("agent-1", "tx-1", {
      type: "transaction.confirmed",
      txHash: "0xfeedface",
      blockNumber: 123,
      confirmations: 2,
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/vault/agent-1/transactions/tx-1/lifecycle",
    );
    expect(lastCapture?.body).toEqual({
      type: "transaction.confirmed",
      txHash: "0xfeedface",
      blockNumber: 123,
      confirmations: 2,
    });
    expect(updated.status).toBe("confirmed");
    expect(updated.confirmedAt).toBeInstanceOf(Date);

    installMockFetch({
      ok: true,
      data: {
        ...tx,
        status: "broadcast",
        txHash: "0xreplacement",
      },
    });
    const replaced = await makeClient().replaceTransaction("agent-1", "tx-1", {
      replacementTxHash: "0xreplacement",
      reason: "speed-up",
      provider: "alchemy",
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/vault/agent-1/transactions/tx-1/replace",
    );
    expect(lastCapture?.body).toEqual({
      replacementTxHash: "0xreplacement",
      reason: "speed-up",
      provider: "alchemy",
    });
    expect(replaced.status).toBe("broadcast");
    expect(replaced.txHash).toBe("0xreplacement");
  });

  it("approveVaultTransaction uses the policy-revalidating vault execution route", async () => {
    installMockFetch({ ok: true, data: { txId: "tx/1", txHash: "0xfeed" } });
    const result = await makeClient().approveVaultTransaction("agent/1", "tx/1");
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/vault/agent%2F1/approve/tx%2F1");
    expect(lastCapture?.body).toEqual({});
    expect(result).toEqual({ txId: "tx/1", txHash: "0xfeed" });
  });

  it("signMessage → POST /vault/:id/sign-message", async () => {
    installMockFetch({ ok: true, data: { signature: "0xsig" } });
    await makeClient().signMessage("agent-1", "hello world", {
      signerId: "signer-1",
      signerSecret: "secret-message-1",
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/vault/agent-1/sign-message");
    expect(lastCapture?.headers["x-steward-signer-id"]).toBe("signer-1");
    expect(lastCapture?.headers["x-steward-signer-secret"]).toBe("secret-message-1");
    expect(lastCapture?.body).toEqual({ message: "hello world" });
  });

  it("signRawHash → POST /vault/:id/sign-raw-hash", async () => {
    installMockFetch({
      ok: true,
      data: {
        signature: "0xsig",
        hash: "0x1111111111111111111111111111111111111111111111111111111111111111",
        walletAddress: "0xabc",
      },
    });
    const result = await makeClient().signRawHash("agent-1", {
      hash: "0x1111111111111111111111111111111111111111111111111111111111111111",
      referenceId: "raw-ref-1",
      signerId: "signer-raw-1",
      signerSecret: "secret-raw-1",
      keyQuorumId: "quorum-raw-1",
      keyQuorumCredentials: [{ signerId: "signer-raw-2", signerSecret: "secret-raw-2" }],
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/vault/agent-1/sign-raw-hash");
    expect(lastCapture?.headers["x-steward-signer-id"]).toBe("signer-raw-1");
    expect(lastCapture?.headers["x-steward-signer-secret"]).toBe("secret-raw-1");
    expect(lastCapture?.headers["x-steward-key-quorum-id"]).toBe("quorum-raw-1");
    expect(lastCapture?.headers["x-steward-key-quorum-credentials"]).toContain("signer-raw-2");
    expect(lastCapture?.body).toEqual({
      hash: "0x1111111111111111111111111111111111111111111111111111111111111111",
      referenceId: "raw-ref-1",
    });
    expect(result.signature).toBe("0xsig");
  });

  it("signBitcoinPsbt → POST /vault/:id/sign-bitcoin-psbt", async () => {
    installMockFetch({
      ok: true,
      data: {
        signedPsbtBase64: "cHNidP8=",
        signedInputs: 1,
        addressType: "p2wpkh",
        network: "testnet",
        walletScope: "bitcoin:testnet:p2wpkh:0:0:0",
        walletAddress: "tb1qexample",
        transactionId: "tx-btc-psbt-1",
        finalizedTxHex: "02000000000100",
        txId: "1".repeat(64),
        vsize: 110,
        feeSats: "10000",
      },
    });
    const result = await makeClient().signBitcoinPsbt("agent-1", {
      walletScope: "bitcoin:testnet:p2wpkh:0:0:0",
      psbtBase64: "cHNidP8=",
      finalize: true,
      referenceId: "btc-psbt-1",
      signerId: "signer-btc-1",
      signerSecret: "secret-btc-1",
      keyQuorumId: "quorum-btc-1",
      keyQuorumCredentials: [{ signerId: "signer-btc-2", signerSecret: "secret-btc-2" }],
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/vault/agent-1/sign-bitcoin-psbt");
    expect(lastCapture?.headers["x-steward-signer-id"]).toBe("signer-btc-1");
    expect(lastCapture?.headers["x-steward-signer-secret"]).toBe("secret-btc-1");
    expect(lastCapture?.headers["x-steward-key-quorum-id"]).toBe("quorum-btc-1");
    expect(lastCapture?.headers["x-steward-key-quorum-credentials"]).toContain("signer-btc-2");
    expect(lastCapture?.body).toEqual({
      walletScope: "bitcoin:testnet:p2wpkh:0:0:0",
      psbtBase64: "cHNidP8=",
      finalize: true,
      referenceId: "btc-psbt-1",
    });
    expect(result.signedInputs).toBe(1);
    expect(result.walletScope).toBe("bitcoin:testnet:p2wpkh:0:0:0");
    expect(result.transactionId).toBe("tx-btc-psbt-1");
    expect(result.txId).toBe("1".repeat(64));
  });

  it("getBalance without chainId → GET /agents/:id/balance (no query param)", async () => {
    installMockFetch({
      ok: true,
      data: {
        agentId: "agent-1",
        walletAddress: "0xabc",
        balances: {
          native: "0",
          nativeFormatted: "0",
          chainId: 8453,
          symbol: "ETH",
        },
      },
    });
    await makeClient().getBalance("agent-1");
    expect(lastCapture?.url).toBe("https://api.steward.example/agents/agent-1/balance");
  });

  it("getBalance with chainId → GET /agents/:id/balance?chainId=1", async () => {
    installMockFetch({
      ok: true,
      data: {
        agentId: "agent-1",
        walletAddress: "0xabc",
        balances: {
          native: "0",
          nativeFormatted: "0",
          chainId: 1,
          symbol: "ETH",
        },
      },
    });
    await makeClient().getBalance("agent-1", 1);
    expect(lastCapture?.url).toBe("https://api.steward.example/agents/agent-1/balance?chainId=1");
  });

  it("getAgentSpend → GET /agents/:id/spend", async () => {
    installMockFetch({
      ok: true,
      data: {
        agentId: "agent-1",
        walletAddress: "0xabc",
        onchain: { todayWei: "1", weekWei: "2", monthWei: "3" },
        realtime: {
          enabled: false,
          periods: [
            { period: "day", spentUsd: null, byHost: {} },
            { period: "week", spentUsd: null, byHost: {} },
            { period: "month", spentUsd: null, byHost: {} },
          ],
        },
        sponsorship: { enabled: false, provider: null },
      },
    });
    const spend = await makeClient().getAgentSpend("agent-1");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe("https://api.steward.example/agents/agent-1/spend");
    expect(spend.onchain.todayWei).toBe("1");
    expect(spend.realtime.enabled).toBe(false);
  });

  it("getAgentAccount → GET /agents/:id/account", async () => {
    installMockFetch({
      ok: true,
      data: {
        id: "agent-1",
        type: "agent",
        agentId: "agent-1",
        tenantId: "tenant-1",
        name: "Test Agent",
        walletAddress: "0xabc",
        walletAddresses: { evm: "0xabc", solana: "sol" },
        wallets: [
          {
            id: "wallet-1",
            chainFamily: "evm",
            address: "0xabc",
            venue: null,
            purpose: "primary",
            createdAt: "2024-01-01T00:00:00.000Z",
          },
        ],
        balances: { evm: null, unavailableReason: "provider unavailable" },
        portfolio: {
          chainId: 8453,
          walletAddress: "0xabc",
          native: null,
          tokens: [
            {
              token: "0x1111111111111111111111111111111111111111",
              symbol: "USDC",
              balance: "1000000",
              formatted: "1",
              decimals: 6,
              usdPrice: 1,
              usdValue: 1,
              usdPriceText: "1",
              usdValueText: "1",
            },
          ],
          totalUsd: 1,
          totalUsdText: "1",
        },
        spend: { todayWei: "1", weekWei: "2", monthWei: "3" },
        capabilities: ["sign_transaction", "transfer"],
        sponsorship: { enabled: false, provider: null },
        createdAt: "2024-01-01T00:00:00.000Z",
      },
    });
    const account = await makeClient().getAgentAccount("agent-1");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe("https://api.steward.example/agents/agent-1/account");
    expect(account.walletAddresses.evm).toBe("0xabc");
    expect(account.portfolio.tokens[0].symbol).toBe("USDC");
    expect(account.capabilities).toContain("transfer");

    await makeClient().getAgentAccount("agent-1", {
      chainId: 8453,
      tokens: ["0x1111111111111111111111111111111111111111"],
    });
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/agents/agent-1/account?chainId=8453&tokens=0x1111111111111111111111111111111111111111",
    );

    await makeClient().getAgentAccountAggregation("agent-1", {
      chainId: 8453,
      tokens: ["0x1111111111111111111111111111111111111111"],
    });
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/agents/agent-1/aggregation?chainId=8453&tokens=0x1111111111111111111111111111111111111111",
    );
  });

  it("agent signer helpers use /agents/:id/signers", async () => {
    const signer = {
      id: "signer-1",
      tenantId: "tenant-1",
      agentId: "agent-1",
      signerType: "delegated",
      subjectType: "wallet",
      subjectId: "0xabc",
      keyType: "p256",
      publicKey: "p256-spki-base64",
      address: "0xabc",
      chainFamily: "evm",
      label: "Ops signer",
      permissions: ["sign_transaction"],
      policyIds: ["policy-1"],
      metadata: {},
      hasCredential: true,
      status: "active",
      createdBy: "user-1",
      createdAt: "2024-01-01T00:00:00.000Z",
      updatedAt: "2024-01-01T00:00:00.000Z",
    };

    installMockFetch({ ok: true, data: { signers: [signer] } });
    const signers = await makeClient().listAgentSigners("agent-1", { status: "active" });
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/agents/agent-1/signers?status=active",
    );
    expect(signers[0].id).toBe("signer-1");
    expect(signers[0].policyIds).toEqual(["policy-1"]);

    installMockFetch({ ok: true, data: { ...signer, credentialSecret: "stwd_signer_secret" } });
    const createdSigner = await makeClient().createAgentSigner("agent-1", {
      signerType: "delegated",
      subjectType: "wallet",
      subjectId: "0xabc",
      address: "0xabc",
      chainFamily: "evm",
      permissions: ["sign_transaction"],
      policyIds: ["policy-1"],
      issueCredential: true,
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/agents/agent-1/signers");
    expect(lastCapture?.body).toMatchObject({ issueCredential: true, policyIds: ["policy-1"] });
    expect(createdSigner.credentialSecret).toBe("stwd_signer_secret");

    installMockFetch({ ok: true, data: { ...signer, id: "signer-p256" } });
    await makeClient().createAuthorizationKey("agent-1", {
      signerType: "delegated",
      subjectType: "external",
      subjectId: "auth-key-1",
      keyType: "p256",
      publicKey: "p256-spki-base64",
      permissions: ["sign_message"],
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/agents/agent-1/signers");
    expect(lastCapture?.body).toMatchObject({
      keyType: "p256",
      publicKey: "p256-spki-base64",
    });

    installMockFetch({ ok: true, data: { ...signer, status: "paused", policyIds: ["policy-2"] } });
    await makeClient().updateAgentSigner("agent-1", "signer-1", {
      status: "paused",
      policyIds: ["policy-2"],
    });
    expect(lastCapture?.method).toBe("PATCH");
    expect(lastCapture?.url).toBe("https://api.steward.example/agents/agent-1/signers/signer-1");
    expect(lastCapture?.body).toMatchObject({ status: "paused", policyIds: ["policy-2"] });

    installMockFetch({ ok: true, data: { ...signer, status: "revoked" } });
    const revoked = await makeClient().revokeAgentSigner("agent-1", "signer-1");
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.url).toBe("https://api.steward.example/agents/agent-1/signers/signer-1");
    expect(revoked.status).toBe("revoked");

    installMockFetch({ ok: true, data: { signers: [signer] } });
    await makeClient().listAuthorizationKeys("agent-1", { status: "active" });
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/agents/agent-1/signers?status=active",
    );
  });

  it("agent key quorum helpers use /agents/:id/key-quorums", async () => {
    const quorum = {
      id: "quorum-1",
      tenantId: "tenant-1",
      agentId: "agent-1",
      name: "Treasury quorum",
      threshold: 2,
      memberSignerIds: ["signer-1", "signer-2"],
      memberQuorumIds: ["child-quorum-1"],
      permissions: ["sign_transaction"],
      metadata: { scope: "treasury" },
      status: "active",
      createdBy: "user-1",
      createdAt: "2024-01-01T00:00:00.000Z",
      updatedAt: "2024-01-01T00:00:00.000Z",
    };

    installMockFetch({ ok: true, data: { quorums: [quorum] } });
    const quorums = await makeClient().listAgentKeyQuorums("agent-1", { status: "active" });
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/agents/agent-1/key-quorums?status=active",
    );
    expect(quorums[0].id).toBe("quorum-1");

    installMockFetch({ ok: true, data: quorum });
    await makeClient().createAgentKeyQuorum("agent-1", {
      name: "Treasury quorum",
      threshold: 2,
      memberSignerIds: ["signer-1", "signer-2"],
      memberQuorumIds: ["child-quorum-1"],
      permissions: ["sign_transaction"],
      metadata: { scope: "treasury" },
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/agents/agent-1/key-quorums");
    expect(lastCapture?.body).toMatchObject({
      threshold: 2,
      memberSignerIds: ["signer-1", "signer-2"],
      memberQuorumIds: ["child-quorum-1"],
    });

    installMockFetch({ ok: true, data: { ...quorum, threshold: 1, status: "paused" } });
    const updated = await makeClient().updateAgentKeyQuorum("agent-1", "quorum-1", {
      threshold: 1,
      status: "paused",
    });
    expect(lastCapture?.method).toBe("PATCH");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/agents/agent-1/key-quorums/quorum-1",
    );
    expect(updated.threshold).toBe(1);

    installMockFetch({ ok: true, data: { ...quorum, status: "revoked" } });
    const revoked = await makeClient().revokeAgentKeyQuorum("agent-1", "quorum-1");
    expect(lastCapture?.method).toBe("DELETE");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/agents/agent-1/key-quorums/quorum-1",
    );
    expect(revoked.status).toBe("revoked");
  });

  it("intent helpers use /intents lifecycle endpoints", async () => {
    const intent = {
      id: "intent-1",
      intent_id: "intent-1",
      tenantId: "tenant-1",
      agentId: "agent-1",
      wallet_id: "agent-1",
      intentType: "wallet_update",
      intent_type: "wallet_update",
      status: "pending",
      resourceType: "agent_wallet",
      resourceId: "agent-1",
      resource_id: "agent-1",
      createdByType: "api-key",
      createdById: "api-key:tenant-1",
      created_by_id: "api-key:tenant-1",
      createdByDisplayName: "ops@example.com",
      created_by_display_name: "ops@example.com",
      authorizationDetails: [],
      authorization_details: [],
      payload: { displayName: "Treasury" },
      executionResult: null,
      execution_result: null,
      expiresAt: "2024-01-01T01:00:00.000Z",
      expires_at: 1704070800000,
      authorizedBy: null,
      authorized_by: null,
      canceledAt: null,
      canceledBy: null,
      canceled_by: null,
      cancellationReason: null,
      cancellation_reason: null,
      expiredAt: null,
      expiredBy: null,
      expired_by: null,
      rejectedAt: null,
      rejectedBy: null,
      rejected_by: null,
      rejectionReason: null,
      rejection_reason: null,
      executedBy: null,
      executed_by: null,
      failedAt: null,
      failedBy: null,
      failed_by: null,
      failureReason: null,
      failure_reason: null,
      createdAt: "2024-01-01T00:00:00.000Z",
      created_at: 1704067200000,
      updatedAt: "2024-01-01T00:00:00.000Z",
      authorizedAt: null,
      executedAt: null,
    };

    installMockFetch({ ok: true, data: { intents: [intent], limit: 10, offset: 0 } });
    const listed = await makeClient().listIntents({
      status: "pending",
      intentType: "wallet_update",
      agentId: "agent-1",
      limit: 10,
    });
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/intents?status=pending&intentType=wallet_update&agentId=agent-1&limit=10",
    );
    expect(listed.intents[0].id).toBe("intent-1");

    installMockFetch({ ok: true, data: { intents: [intent], limit: 10, offset: 0 } });
    await makeClient().listIntents({
      intent_type: "policy_rule_create",
      wallet_id: "agent-1",
      limit: 10,
    });
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe(
      "https://api.steward.example/intents?intent_type=policy_rule_create&wallet_id=agent-1&limit=10",
    );

    installMockFetch({ ok: true, data: intent });
    await makeClient().createIntent({
      intentType: "wallet_update",
      agentId: "agent-1",
      resourceType: "agent_wallet",
      resourceId: "agent-1",
      ttlSeconds: 300,
      payload: { displayName: "Treasury" },
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/intents");
    expect(lastCapture?.body).toMatchObject({ intentType: "wallet_update" });

    installMockFetch({ ok: true, data: intent });
    await makeClient().createIntent({
      intent_type: "policy_rule_create",
      wallet_id: "agent-1",
      resource_type: "agent_policy_rule",
      resource_id: "rule-1",
      ttl_seconds: 300,
      payload: { rule: { id: "rule-1" } },
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/intents");
    expect(lastCapture?.body).toMatchObject({
      intent_type: "policy_rule_create",
      wallet_id: "agent-1",
    });

    installMockFetch({ ok: true, data: intent });
    await makeClient().getIntent("intent-1");
    expect(lastCapture?.method).toBe("GET");
    expect(lastCapture?.url).toBe("https://api.steward.example/intents/intent-1");

    installMockFetch({ ok: true, data: { ...intent, status: "authorized" } });
    await makeClient().authorizeIntent("intent-1", { reason: "reviewed" });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/intents/intent-1/authorize");
    expect(lastCapture?.body).toEqual({ reason: "reviewed" });

    installMockFetch({ ok: true, data: { ...intent, status: "authorized" } });
    await makeClient().approveIntent("intent-1", { reason: "approved" });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/intents/intent-1/approve");
    expect(lastCapture?.body).toEqual({ reason: "approved" });

    installMockFetch({ ok: true, data: { ...intent, status: "executed" } });
    await makeClient().executeIntent("intent-1", { executionResult: { ok: true } });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/intents/intent-1/execute");
    expect(lastCapture?.body).toEqual({ executionResult: { ok: true } });

    installMockFetch({ ok: true, data: { ...intent, status: "canceled" } });
    await makeClient().cancelIntent("intent-1", { reason: "withdrawn" });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/intents/intent-1/cancel");
    expect(lastCapture?.body).toEqual({ reason: "withdrawn" });
  });

  it("createWalletBatch → POST /agents/batch", async () => {
    installMockFetch({ ok: true, data: { created: [mockAgent], errors: [] } });
    await makeClient().createWalletBatch([
      { id: "a1", name: "Agent 1", externalId: "wallet-ext-1" },
    ]);
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/agents/batch");
    expect((lastCapture?.body as Record<string, unknown>)?.agents).toEqual([
      { id: "a1", name: "Agent 1", platformId: "wallet-ext-1" },
    ]);
  });

  it("createWalletsBatch maps Privy-style externalId to platformId", async () => {
    installMockFetch({ ok: true, data: { created: [mockAgent], errors: [] } });
    await makeClient().createWalletsBatch([
      { id: "wallet-1", name: "Treasury", externalId: "crm-1" },
    ]);
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/wallets/batch");
    expect(lastCapture?.body).toEqual({
      wallets: [{ id: "wallet-1", name: "Treasury", externalId: "crm-1" }],
    });
  });

  it("createPregeneratedUserWallets → POST /agents/pregenerated", async () => {
    installMockFetch({
      ok: true,
      data: {
        wallets: [{ agent: mockAgent, claimToken: "stwd_claim_secret" }],
        warning: "shown once",
      },
    });
    const result = await makeClient().createPregeneratedUserWallets({
      count: 1,
      namePrefix: "Invite wallet",
    });
    expect(lastCapture?.method).toBe("POST");
    expect(lastCapture?.url).toBe("https://api.steward.example/agents/pregenerated");
    expect(lastCapture?.body).toEqual({
      count: 1,
      namePrefix: "Invite wallet",
      applyPolicies: undefined,
    });
    expect(result.wallets[0]?.agent.createdAt).toBeInstanceOf(Date);
    expect(result.wallets[0]?.claimToken).toBe("stwd_claim_secret");
  });
});

describe("StewardClient audit helpers", () => {
  it("fetches filtered raw audit events", async () => {
    installMockFetch({
      ok: true,
      data: {
        data: [
          {
            id: 1,
            seq: 7,
            actor_type: "user",
            actor_id: "user-1",
            action: "wallet.sign",
            resource_type: "wallet",
            resource_id: "wallet-1",
            metadata: {},
            created_at: "2026-05-31T00:00:00.000Z",
          },
        ],
        pagination: { page: 1, limit: 25, total: 1, totalPages: 1 },
      },
    });

    const events = await makeClient().getAuditEvents({
      actorType: "user",
      actorId: "user-1",
      resourceType: "wallet",
      actionPrefix: "wallet.",
      metadata: {
        "adapter.kind": "swap",
        status: "signed",
      },
      dateFrom: "2026-05-01T00:00:00.000Z",
      limit: 25,
    });

    expect(lastCapture?.url).toBe(
      "https://api.steward.example/audit/events?actionPrefix=wallet.&actorType=user&actorId=user-1&resourceType=wallet&metadata.adapter.kind=swap&metadata.status=signed&dateFrom=2026-05-01T00%3A00%3A00.000Z&limit=25",
    );
    expect(events.data[0].action).toBe("wallet.sign");
    expect(events.pagination.total).toBe(1);
  });
});

// ─── Error Handling Tests ─────────────────────────────────────────────────

describe("Error handling", () => {
  it("throws StewardApiError on non-ok API response", async () => {
    installMockFetch({ ok: false, error: "Agent not found" }, 404);
    const client = makeClient();
    await expect(client.getAgent("missing-agent")).rejects.toThrow(StewardApiError);
  });

  it("StewardApiError carries correct status code", async () => {
    installMockFetch({ ok: false, error: "Unauthorized" }, 401);
    const client = makeClient();
    let caught: StewardApiError | null = null;
    try {
      await client.getAgent("agent-1");
    } catch (e) {
      caught = e as StewardApiError;
    }
    expect(caught).not.toBeNull();
    expect(caught?.status).toBe(401);
    expect(caught?.message).toBe("Unauthorized");
    expect(caught?.name).toBe("StewardApiError");
  });

  it("StewardApiError carries response data payload", async () => {
    const errorData = {
      results: [{ policyId: "p1", type: "spending-limit", passed: false }],
    };
    installMockFetch({ ok: false, error: "Policy rejected", data: errorData }, 403);
    const client = makeClient();
    let caught: StewardApiError | null = null;
    try {
      await client.signTransaction("agent-1", {
        to: "0x1234567890123456789012345678901234567890",
        value: "1000000000000000000",
      });
    } catch (e) {
      caught = e as StewardApiError;
    }
    expect(caught).not.toBeNull();
    expect(caught?.data).toEqual(errorData);
  });

  it("throws StewardApiError on network failure (fetch throws)", async () => {
    installNetworkErrorFetch();
    const client = makeClient();
    let caught: StewardApiError | null = null;
    try {
      await client.listAgents();
    } catch (e) {
      caught = e as StewardApiError;
    }
    expect(caught).not.toBeNull();
    expect(caught?.name).toBe("StewardApiError");
    expect(caught?.status).toBe(0);
    expect(caught?.message).toBe("Network request failed");
    expect(caught?.message).not.toContain("connection refused");
  });

  it("bounds stalled response headers with an end-to-end deadline", async () => {
    global.fetch = (_input: RequestInfo | URL, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        const signal = init?.signal;
        const rejectOnAbort = () => reject(new Error("socket secret from abort rejection"));
        if (signal?.aborted) rejectOnAbort();
        else signal?.addEventListener("abort", rejectOnAbort, { once: true });
      });

    const startedAt = Date.now();
    const error = await makeClient({ requestTimeoutMs: 25 })
      .listAgents()
      .catch((caught) => caught);

    expect(error).toBeInstanceOf(StewardApiError);
    expect(error.status).toBe(0);
    expect(error.message).toBe("Steward API request timed out");
    expect(error.message).not.toContain("socket secret");
    expect(Date.now() - startedAt).toBeLessThan(1_000);
  });

  it("bounds a stalled response body and swallows body-cancel rejection details", async () => {
    let cancelCalled = false;
    global.fetch = async () =>
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('{"ok":true,"data":'));
          },
          cancel() {
            cancelCalled = true;
            return Promise.reject(new Error("stream cancel secret"));
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );

    const error = await makeClient({ requestTimeoutMs: 25 })
      .listAgents()
      .catch((caught) => caught);

    expect(error).toBeInstanceOf(StewardApiError);
    expect(error.status).toBe(0);
    expect(error.message).toBe("Steward API request timed out");
    expect(error.message).not.toContain("stream cancel secret");
    expect(cancelCalled).toBe(true);
  });

  it("rejects oversized declared and streaming response bodies without echoing content", async () => {
    const secret = "upstream-response-secret";
    global.fetch = async () =>
      new Response(secret, {
        status: 200,
        headers: { "Content-Length": "4096", "Content-Type": "application/json" },
      });
    let error = await makeClient({ maxResponseBodyBytes: 32 })
      .listAgents()
      .catch((caught) => caught);
    expect(error).toBeInstanceOf(StewardApiError);
    expect(error.message).toBe("Steward API response exceeded the configured size limit");
    expect(error.message).not.toContain(secret);

    global.fetch = async () =>
      new Response(new TextEncoder().encode(`{"ok":false,"error":"${secret}"}`), {
        status: 502,
        headers: { "Content-Type": "application/json" },
      });
    error = await makeClient({ maxResponseBodyBytes: 16 })
      .listAgents()
      .catch((caught) => caught);
    expect(error).toBeInstanceOf(StewardApiError);
    expect(error.message).toBe("Steward API response exceeded the configured size limit");
    expect(error.message).not.toContain(secret);
  });

  it("throws StewardApiError on invalid JSON response", async () => {
    installBadJsonFetch(200);
    const client = makeClient();
    await expect(client.listAgents()).rejects.toThrow(StewardApiError);
  });

  it("createWallet rethrows StewardApiError on 409 Conflict", async () => {
    installMockFetch({ ok: false, error: "Agent already exists" }, 409);
    const client = makeClient();
    let caught: StewardApiError | null = null;
    try {
      await client.createWallet("agent-1", "Duplicate");
    } catch (e) {
      caught = e as StewardApiError;
    }
    expect(caught?.status).toBe(409);
    expect(caught?.message).toContain("already exists");
  });

  it("setPolicies throws on error without returning data", async () => {
    installMockFetch({ ok: false, error: "Forbidden" }, 403);
    const client = makeClient();
    await expect(client.setPolicies("agent-1", [])).rejects.toThrow(StewardApiError);
  });
});

// ─── Response Parsing Tests ───────────────────────────────────────────────

describe("Response parsing", () => {
  it("listAgents consumes the canonical paginated response and returns parsed agents", async () => {
    installMockFetch({
      ok: true,
      data: { agents: [mockAgent], limit: 25, offset: 0 },
    });
    const agents = await makeClient().listAgents();
    expect(agents).toHaveLength(1);
    expect(agents[0].id).toBe("agent-1");
    expect(agents[0].name).toBe("Test Agent");
  });

  it("listAgents parses createdAt as Date object", async () => {
    installMockFetch({
      ok: true,
      data: { agents: [mockAgent], limit: 100, offset: 0 },
    });
    const agents = await makeClient().listAgents();
    // parseAgentIdentity converts createdAt string to Date
    expect(agents[0].createdAt).toBeInstanceOf(Date);
  });

  it("listAgentsPage preserves canonical pagination metadata and sends page parameters", async () => {
    installMockFetch({
      ok: true,
      data: { agents: [mockAgent], limit: 10, offset: 20 },
    });

    const page = await makeClient().listAgentsPage({ limit: 10, offset: 20 });

    expect(lastCapture?.url).toBe("https://api.steward.example/agents?limit=10&offset=20");
    expect(page.limit).toBe(10);
    expect(page.offset).toBe(20);
    expect(page.agents[0]?.createdAt).toBeInstanceOf(Date);
  });

  it("listAgents walks every canonical page before returning the historical array shape", async () => {
    const requestedUrls: string[] = [];
    global.fetch = async (input: RequestInfo | URL) => {
      const url =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      requestedUrls.push(url);
      const offset = Number(new URL(url).searchParams.get("offset") ?? "0");
      const pageAgents =
        offset === 0
          ? [mockAgent, { ...mockAgent, id: "agent-2" }]
          : [{ ...mockAgent, id: "agent-3" }];
      return new Response(
        JSON.stringify({
          ok: true,
          data: { agents: pageAgents, limit: 2, offset },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    };

    const agents = await makeClient().listAgents();

    expect(requestedUrls).toEqual([
      "https://api.steward.example/agents?limit=200&offset=0",
      "https://api.steward.example/agents?limit=200&offset=2",
    ]);
    expect(agents.map((agent) => agent.id)).toEqual(["agent-1", "agent-2", "agent-3"]);
  });

  it("listAgents fails closed on repeated agents across pages", async () => {
    global.fetch = async (input: RequestInfo | URL) => {
      const url = new URL(
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url,
      );
      const offset = Number(url.searchParams.get("offset"));
      return new Response(
        JSON.stringify({
          ok: true,
          data: {
            agents: offset === 0 ? [mockAgent, { ...mockAgent, id: "agent-2" }] : [mockAgent],
            limit: 2,
            offset,
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    };

    await expect(makeClient().listAgents()).rejects.toThrow("Duplicate agent");
  });

  it("getTransactionHistory walks every canonical page", async () => {
    const requestedUrls: string[] = [];
    const tx = (id: string) => ({
      id,
      agentId: "agent-1",
      status: "pending",
      request: {
        agentId: "agent-1",
        tenantId: "tenant-1",
        to: "0x1111111111111111111111111111111111111111",
        value: "1",
        chainId: 8453,
      },
      policyResults: [],
      createdAt: "2026-08-20T00:00:00.000Z",
    });
    global.fetch = async (input: RequestInfo | URL) => {
      const url = new URL(
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url,
      );
      requestedUrls.push(url.toString());
      const offset = Number(url.searchParams.get("offset"));
      const transactions = offset === 0 ? [tx("tx-1"), tx("tx-2")] : [tx("tx-3")];
      return new Response(JSON.stringify({ ok: true, data: { transactions, limit: 2, offset } }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    const transactions = await makeClient().getTransactionHistory("agent-1");
    expect(requestedUrls).toEqual([
      "https://api.steward.example/vault/agent-1/history?limit=200&offset=0",
      "https://api.steward.example/vault/agent-1/history?limit=200&offset=2",
    ]);
    expect(transactions.map((transaction) => transaction.id)).toEqual(["tx-1", "tx-2", "tx-3"]);
  });

  it("listAgents retains compatibility with legacy bare-array responses", async () => {
    installMockFetch({ ok: true, data: [mockAgent] });

    const page = await makeClient().listAgentsPage();

    expect(page).toMatchObject({ limit: 1, offset: 0 });
    expect(page.agents[0]?.id).toBe("agent-1");
  });

  it("getAgent returns single agent", async () => {
    installMockFetch({ ok: true, data: mockAgent });
    const agent = await makeClient().getAgent("agent-1");
    expect(agent.id).toBe("agent-1");
    expect(agent.walletAddress).toBe("0xabcdef0123456789abcdef0123456789abcdef01");
  });

  it("getPolicies returns array of PolicyRule", async () => {
    installMockFetch({ ok: true, data: [mockPolicy] });
    const policies = await makeClient().getPolicies("agent-1");
    expect(policies).toHaveLength(1);
    expect(policies[0].id).toBe("rule-1");
    expect(policies[0].type).toBe("spending-limit");
  });

  it("signTransaction returns txHash on success", async () => {
    installMockFetch({ ok: true, data: { txHash: "0xdeadbeef123" } });
    const result = await makeClient().signTransaction("agent-1", {
      to: "0x1234567890123456789012345678901234567890",
      value: "1000000000000000000",
    });
    expect(result).toEqual({ txHash: "0xdeadbeef123" });
  });

  it("signTransaction returns pending_approval when status 202", async () => {
    // The client treats 202 + pending_approval data as a valid result (not an error)
    installMockFetch(
      {
        ok: false,
        error: "Approval required",
        data: {
          status: "pending_approval",
          results: [{ policyId: "p1", type: "auto-approve-threshold", passed: false }],
        },
      },
      202,
    );
    const result = await makeClient().signTransaction("agent-1", {
      to: "0x1234567890123456789012345678901234567890",
      value: "5000000000000000000",
    });
    expect((result as { status: string }).status).toBe("pending_approval");
  });

  it("signTransaction returns a typed outcome_unknown result when status is 202", async () => {
    const txHash = `0x${"ab".repeat(32)}`;
    installMockFetch(
      {
        ok: false,
        error: "Broadcast outcome is unknown; reconcile the transaction hash before retrying",
        data: {
          code: "external_broadcast_outcome_unknown",
          txId: "tx-outcome-unknown",
          txHash,
          reconciliationRequired: true,
        },
      },
      202,
    );

    const result = await makeClient().signTransaction("agent-1", {
      to: "0x1234567890123456789012345678901234567890",
      value: "1",
    });

    expect(isStewardBroadcastOutcomeUnknown(result)).toBe(true);
    if (!isStewardBroadcastOutcomeUnknown(result)) throw new Error("expected outcome_unknown");
    expect(result).toEqual({
      code: "external_broadcast_outcome_unknown",
      txId: "tx-outcome-unknown",
      txHash,
      reconciliationRequired: true,
    });
  });

  it("signMessage returns signature string", async () => {
    const sig =
      "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
    installMockFetch({ ok: true, data: { signature: sig } });
    const result = await makeClient().signMessage("agent-1", "test");
    expect(result.signature).toBe(sig);
  });

  it("createWalletBatch returns created and errors arrays", async () => {
    installMockFetch({
      ok: true,
      data: {
        created: [mockAgent],
        errors: [{ id: "agent-bad", error: "Already exists" }],
      },
    });
    const result = await makeClient().createWalletBatch([
      { id: "agent-1", name: "Agent 1" },
      { id: "agent-bad", name: "Bad Agent" },
    ]);
    expect(result.created).toHaveLength(1);
    expect(result.errors).toHaveLength(1);
    expect(result.errors[0].id).toBe("agent-bad");
  });
});

describe("Condition set items", () => {
  const mockItem = {
    id: "item-1",
    conditionSetId: "set-1",
    tenantId: "tenant-1",
    value: "0x1234567890123456789012345678901234567890",
    label: "treasury",
    metadata: {},
    createdAt: "2026-06-04T00:00:00.000Z",
    updatedAt: "2026-06-04T00:00:00.000Z",
  };

  it("lists condition set items with pagination metadata", async () => {
    installMockFetch({
      ok: true,
      data: { items: [mockItem], limit: 1, offset: 2 },
    });

    const result = await makeClient().listConditionSetItemsPage("set-1", {
      limit: 1,
      offset: 2,
    });

    expect(lastCapture?.url).toContain("/condition-sets/set-1/items?limit=1&offset=2");
    expect(result).toEqual({ items: [mockItem], limit: 1, offset: 2 });
  });

  it("keeps listConditionSetItems backward-compatible as an array helper", async () => {
    installMockFetch({
      ok: true,
      data: { items: [mockItem], limit: 1, offset: 0 },
    });

    const result = await makeClient().listConditionSetItems("set-1");

    expect(result).toEqual([mockItem]);
  });

  it("gets and updates condition set items by item id", async () => {
    installMockFetch({ ok: true, data: mockItem });
    const item = await makeClient().getConditionSetItem("set-1", "item-1");
    expect(lastCapture?.url).toContain("/condition-sets/set-1/items/item-1");
    expect(item).toEqual(mockItem);

    installMockFetch({ ok: true, data: { ...mockItem, label: "ops" } });
    const updated = await makeClient().updateConditionSetItem("set-1", "item-1", {
      label: "ops",
    });
    expect(lastCapture?.method).toBe("PATCH");
    expect(lastCapture?.body).toEqual({ label: "ops" });
    expect(updated.label).toBe("ops");
  });
});

// ─── StewardApiError Class Tests ──────────────────────────────────────────

describe("StewardApiError", () => {
  it("constructs with message, status, and optional data", () => {
    const err = new StewardApiError("Something went wrong", 500, {
      detail: "internal",
    });
    expect(err.message).toBe("Something went wrong");
    expect(err.status).toBe(500);
    expect(err.data).toEqual({ detail: "internal" });
    expect(err.name).toBe("StewardApiError");
  });

  it("constructs without data (undefined)", () => {
    const err = new StewardApiError("Not found", 404);
    expect(err.status).toBe(404);
    expect(err.data).toBeUndefined();
  });

  it("is an instance of Error", () => {
    const err = new StewardApiError("test", 500);
    expect(err).toBeInstanceOf(Error);
    expect(err).toBeInstanceOf(StewardApiError);
  });

  it("status 0 indicates a network-level failure (no HTTP response)", () => {
    const err = new StewardApiError("Network request failed", 0);
    expect(err.status).toBe(0);
  });
});

describe("StewardClient proxy approvals", () => {
  it("registers approval-gated routes", async () => {
    installMockFetch({
      ok: true,
      data: { id: "route-1", requiresApproval: true, createdAt: "now" },
    });
    await makeClient().createRoute({
      secretId: "secret-1",
      agentId: "agent-1",
      hostPattern: "api.example.com",
      injectAs: "header",
      requiresApproval: true,
      approvalConfig: { ttlSeconds: 60 },
    });
    expect(lastCapture?.url).toEndWith("/secrets/routes");
    expect(lastCapture?.body).toMatchObject({
      requiresApproval: true,
      approvalConfig: { ttlSeconds: 60 },
    });
  });

  it("lists, approves, denies, and polls proxy requests", async () => {
    const client = makeClient();
    installMockFetch({ ok: true, data: [] });
    await client.listPendingProxyRequests("pending");
    expect(lastCapture?.url).toEndWith("/approvals/proxy?status=pending");
    installMockFetch({ ok: true, data: { id: "p1", status: "approved" } });
    await client.approveProxyRequest("p1");
    expect(lastCapture).toMatchObject({
      method: "POST",
      url: "https://api.steward.example/approvals/proxy/p1/approve",
    });
    installMockFetch({ ok: true, data: { id: "p1", status: "denied" } });
    await client.denyProxyRequest("p1", "no");
    expect(lastCapture?.body).toEqual({ reason: "no" });
    installMockFetch({ ok: true, data: { id: "p1", status: "pending" } });
    await client.getPendingProxyRequest("p1");
    expect(lastCapture?.url).toEndWith("/approvals/proxy/p1");
  });
});

describe("StewardClient tenant approvals", () => {
  it("sends the agent filter with pagination parameters", async () => {
    installMockFetch({ ok: true, data: [] });

    await makeClient().listApprovals({
      status: "pending",
      agentId: "agent with spaces",
      limit: 200,
      cursorRequestedAt: "2026-01-01T00:00:00.000Z",
      cursorId: "approval-200",
    });

    expect(lastCapture?.url).toBe(
      "https://api.steward.example/approvals?status=pending&agentId=agent+with+spaces&limit=200&cursorRequestedAt=2026-01-01T00%3A00%3A00.000Z&cursorId=approval-200",
    );
  });

  it("does not silently drop explicitly invalid filter and pagination values", async () => {
    installMockFetch({ ok: true, data: [] });

    await makeClient().listApprovals({ agentId: "", limit: 0, offset: 0 });

    expect(lastCapture?.url).toBe(
      "https://api.steward.example/approvals?agentId=&limit=0&offset=0",
    );
  });
});
