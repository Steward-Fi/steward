// Explicit per-chain RPC resolution, readiness preflight and redaction.
import { afterAll, afterEach, beforeAll, describe, expect, spyOn, test } from "bun:test";

import { agents, closeDb, encryptedChainKeys, getDb, tenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";

import {
  assertChainRpcReady,
  ChainRpcNotConfiguredError,
  chainRpcConfigFromEnv,
  chainRpcEnvKey,
  parseRequiredExplicitRpcChainIds,
  RPC_ENDPOINT_REDACTED,
  redactRpcEndpoints,
  redactRpcError,
  resolveEvmRpcUrl,
} from "../chain-rpc";
import { KeyStore } from "../keystore";
import { Vault } from "../vault";

const SECRET = "k3yS3cr3tPathSegment0123456789";
const EXPLICIT = `https://rpc-provider.invalid/v2/${SECRET}?apikey=QueryToken987654`;
const DEFAULTS = { 8453: "https://public-default.invalid" };

describe("parseRequiredExplicitRpcChainIds", () => {
  test("empty -> empty set", () => {
    expect(parseRequiredExplicitRpcChainIds(undefined)).toEqual(new Set());
    expect(parseRequiredExplicitRpcChainIds("  ")).toEqual(new Set());
  });
  test("comma list", () => {
    expect(parseRequiredExplicitRpcChainIds(" 8453, 84532 ,")).toEqual(new Set([8453, 84532]));
  });
  test("wildcard", () => {
    expect(parseRequiredExplicitRpcChainIds("*")).toBe("all");
    expect(parseRequiredExplicitRpcChainIds("ALL")).toBe("all");
  });
  test("garbage throws instead of silently disabling", () => {
    expect(() => parseRequiredExplicitRpcChainIds("8453,base")).toThrow();
    expect(() => parseRequiredExplicitRpcChainIds("0")).toThrow();
  });
});

describe("chainRpcConfigFromEnv", () => {
  test("reads STEWARD_EVM_RPC_URL_<id> for given and required chains", () => {
    const env: Record<string, string> = {
      STEWARD_EVM_RPC_URL_1: "https://one.invalid",
      STEWARD_EVM_RPC_URL_999: "https://nine.invalid",
      STEWARD_REQUIRE_EXPLICIT_RPC_CHAIN_IDS: "999",
    };
    const cfg = chainRpcConfigFromEnv((n) => env[n], [1, 8453]);
    expect(cfg.chainRpcUrls).toEqual({ 1: "https://one.invalid", 999: "https://nine.invalid" });
    expect(cfg.requireExplicitRpcChainIds).toEqual(new Set([999]));
    expect(chainRpcEnvKey(8453)).toBe("STEWARD_EVM_RPC_URL_8453");
  });
});

describe("resolveEvmRpcUrl", () => {
  test("legacy behaviour when nothing is required", () => {
    expect(resolveEvmRpcUrl(8453, {}, DEFAULTS)).toBe(DEFAULTS[8453]);
    expect(resolveEvmRpcUrl(77, { rpcUrl: "https://tenant.invalid" }, DEFAULTS)).toBe(
      "https://tenant.invalid",
    );
  });

  test("explicit endpoint wins even when not required", () => {
    expect(resolveEvmRpcUrl(8453, { chainRpcUrls: { 8453: EXPLICIT } }, DEFAULTS)).toBe(
      new URL(EXPLICIT).toString(),
    );
  });

  test("required chain never falls back to public default or RPC_URL", () => {
    const cfg = {
      rpcUrl: "https://tenant.invalid",
      requireExplicitRpcChainIds: new Set([8453]),
    };
    expect(() => resolveEvmRpcUrl(8453, cfg, DEFAULTS)).toThrow(ChainRpcNotConfiguredError);
    // Unlisted chains keep legacy behaviour.
    expect(resolveEvmRpcUrl(1, cfg, { 1: "https://eth.invalid" })).toBe("https://eth.invalid");
  });

  test("required chain rejects http and malformed values without echoing them", () => {
    const base = { requireExplicitRpcChainIds: new Set([8453]) };
    for (const bad of [`http://insecure.invalid/${SECRET}`, `not a url ${SECRET}`]) {
      let message = "";
      try {
        resolveEvmRpcUrl(8453, { ...base, chainRpcUrls: { 8453: bad } }, DEFAULTS);
      } catch (error) {
        expect(error).toBeInstanceOf(ChainRpcNotConfiguredError);
        message = (error as Error).message;
      }
      expect(message).toContain("STEWARD_EVM_RPC_URL_8453");
      expect(message).not.toContain(SECRET);
      expect(message).not.toContain("insecure.invalid");
    }
  });

  test("wildcard requires every EVM chain but never Solana", () => {
    const cfg = { requireExplicitRpcChainIds: "all" as const };
    expect(() => assertChainRpcReady(1, cfg)).toThrow(ChainRpcNotConfiguredError);
    expect(() => assertChainRpcReady(101, cfg)).not.toThrow();
    expect(() => assertChainRpcReady(102, cfg)).not.toThrow();
  });
});

describe("redaction", () => {
  test("redacts full URL, host, path secret and query token", () => {
    const text = `failed ${EXPLICIT} host rpc-provider.invalid seg ${SECRET} q QueryToken987654 enc ${encodeURIComponent(EXPLICIT)}`;
    const out = redactRpcEndpoints(text, [EXPLICIT]);
    expect(out).not.toContain(SECRET);
    expect(out).not.toContain("QueryToken987654");
    expect(out).not.toContain("rpc-provider.invalid");
    expect(out).toContain(RPC_ENDPOINT_REDACTED);
  });

  test("strips unknown URLs by pattern and is idempotent", () => {
    const once = redactRpcEndpoints("see wss://other.invalid/abc and https://x.invalid/y?z=1");
    expect(once).not.toContain("other.invalid");
    expect(once).not.toContain("x.invalid");
    expect(redactRpcEndpoints(once)).toBe(once);
  });

  test("redactRpcError walks causes and drops the original object", () => {
    const inner = new Error(`connect ECONNREFUSED ${EXPLICIT}`);
    const outer = new Error("HTTP request failed", { cause: inner });
    (outer as { details?: string }).details = EXPLICIT;
    const wrapped = redactRpcError(outer, [EXPLICIT]);
    expect(wrapped.message).toContain("HTTP request failed");
    expect(wrapped.message).not.toContain(SECRET);
    expect(wrapped.cause).toBeUndefined();
    expect(JSON.stringify(Object.entries(wrapped))).not.toContain(SECRET);
  });
});

// ─── Vault seam: preflight runs before any key lookup/decrypt ────────────────

describe("Vault.signTransaction RPC preflight (PGLite)", () => {
  const TENANT = "chain-rpc-tenant";
  const AGENT = "chain-rpc-agent";
  let decryptSpy: ReturnType<typeof spyOn> | undefined;
  let fetchSpy: ReturnType<typeof spyOn> | undefined;

  beforeAll(async () => {
    const { db, client } = await createPGLiteDb("memory://");
    setPGLiteOverride(db as never, async () => {
      await client.close();
    });
    await getDb().insert(tenants).values({ id: TENANT, name: "T", apiKeyHash: "h" });
    const vault = new Vault({ masterPassword: "chain-rpc-test-master-password" });
    await vault.createAgent(TENANT, AGENT, "Agent");
    const keys = await getDb().select().from(encryptedChainKeys);
    expect(keys.length).toBeGreaterThan(0);
    decryptSpy = spyOn(KeyStore.prototype, "decrypt");
    fetchSpy = spyOn(globalThis, "fetch");
  });

  afterEach(() => {
    decryptSpy?.mockClear();
    fetchSpy?.mockClear();
  });

  afterAll(async () => {
    decryptSpy?.mockRestore();
    fetchSpy?.mockRestore();
    await closeDb();
  });

  test("missing explicit endpoint throws before decrypt or network", async () => {
    const vault = new Vault({
      masterPassword: "chain-rpc-test-master-password",
      rpcUrl: "https://tenant-wide.invalid",
      requireExplicitRpcChainIds: new Set([8453]),
    });
    await expect(
      vault.signTransaction({
        tenantId: TENANT,
        agentId: AGENT,
        to: "0x1111111111111111111111111111111111111111",
        value: "1",
        chainId: 8453,
        broadcast: false,
      }),
    ).rejects.toBeInstanceOf(ChainRpcNotConfiguredError);
    expect(decryptSpy).not.toHaveBeenCalled();
    expect(fetchSpy).not.toHaveBeenCalled();
    const [row] = await getDb().select({ id: agents.id }).from(agents);
    expect(row?.id).toBe(AGENT);
  });

  test("rpcPassthrough on a required chain fails closed without fetch", async () => {
    const vault = new Vault({
      masterPassword: "chain-rpc-test-master-password",
      rpcUrl: "https://tenant-wide.invalid",
      requireExplicitRpcChainIds: new Set([8453]),
    });
    await expect(
      vault.rpcPassthrough({ chainId: 8453, method: "eth_blockNumber" }),
    ).rejects.toBeInstanceOf(ChainRpcNotConfiguredError);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  test("rpcPassthrough transport errors are redacted", async () => {
    fetchSpy?.mockImplementationOnce(async () => {
      throw new Error(`fetch failed for ${EXPLICIT}`);
    });
    const vault = new Vault({
      masterPassword: "chain-rpc-test-master-password",
      chainRpcUrls: { 8453: EXPLICIT },
      requireExplicitRpcChainIds: new Set([8453]),
    });
    let message = "";
    try {
      await vault.rpcPassthrough({ chainId: 8453, method: "eth_blockNumber" });
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).toContain("fetch failed");
    expect(message).not.toContain(SECRET);
    expect(message).not.toContain("QueryToken987654");
  });
});
