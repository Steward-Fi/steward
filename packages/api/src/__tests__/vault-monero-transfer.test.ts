/**
 * Monero transfer + balance routes: policy gating (raw-signing-chain presence
 * and allowlists), idempotency, fee caps, referenceId dedupe, signing freeze
 * (423), transactions/audit rows, and the two-phase prepare→relay flow.
 *
 * The monero-wallet-rpc sidecar is simulated by a scripted global fetch so
 * the REAL MoneroWalletRpcBackend code path runs with zero network. Key and
 * address crypto is covered by the vault package's official-vector tests.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "bun:test";
import { closeDb, getDb, policies, tenants, transactions, vaultSigningFreezes } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import {
  generateMoneroWallet,
  type MoneroBalanceResult,
  type MoneroKeyPayloadV1,
  type MoneroTransferDestination,
  type MoneroWalletBackend,
  type PreparedMoneroTransfer,
  Vault,
} from "@stwd/vault";
import { eq, sql } from "drizzle-orm";
import { Hono } from "hono";
import { idempotencyMiddleware, MemoryIdempotencyStore } from "../middleware/idempotency";
import type { AppVariables } from "../services/context";

const TENANT_ID = `monero-tenant-${Date.now()}`;
const AGENT_ID = `monero-agent-${Date.now()}`;
const NO_POLICY_AGENT_ID = `monero-nopolicy-agent-${Date.now()}`;
const WRONG_CHAIN_AGENT_ID = `monero-wrongchain-agent-${Date.now()}`;
const SPEND_LIMIT_AGENT_ID = `monero-spend-agent-${Date.now()}`;
const FROZEN_AGENT_ID = `monero-frozen-agent-${Date.now()}`;

const SCOPE = "monero:mainnet:0";
const FAKE_WALLET_RPC_URL = "http://monero-wallet-rpc:18083/json_rpc";
const FAKE_DAEMON_URL = "http://monero-daemon:18089";
const SCRIPTED_TX_HASH = "ab".repeat(32);
const SCRIPTED_FEE_PICONERO = 25_000_000n;
const ORIGINAL_REDIS_URL = process.env.REDIS_URL;

const allowedRecipient = generateMoneroWallet("mainnet").address;
const deniedRecipient = generateMoneroWallet("mainnet").address;
const stagenetRecipient = generateMoneroWallet("stagenet").address;

/**
 * Backend used only for wallet creation in test setup: approves the
 * dual-derivation check without a sidecar.
 */
class SetupMoneroBackend implements MoneroWalletBackend {
  readonly network = "mainnet" as const;
  async getDaemonHeight(): Promise<number> {
    return 3_400_000;
  }
  async verifyWalletKeys(): Promise<void> {}
  async getBalance(): Promise<MoneroBalanceResult> {
    throw new Error("not used in setup");
  }
  async prepareTransfer(
    _payload: MoneroKeyPayloadV1,
    _context: unknown,
    _request: { destinations: MoneroTransferDestination[] },
  ): Promise<PreparedMoneroTransfer> {
    throw new Error("not used in setup");
  }
  async relayTransfer(
    _payload: MoneroKeyPayloadV1,
    _context: unknown,
    _txMetadata: string,
    _expectedTxHash: string,
  ): Promise<{ txHash: string }> {
    throw new Error("not used in setup");
  }
  async getTransactionStatus(): Promise<"not_found"> {
    return "not_found";
  }
  async discardPreparedTransfer(): Promise<void> {}
}

/** Scripted monero-wallet-rpc + daemon: records every JSON-RPC method call. */
function installScriptedMoneroRpc() {
  const realFetch = globalThis.fetch;
  const rpcCalls: Array<{ method: string; params: Record<string, unknown> }> = [];
  const walletFiles = new Map<string, { address: string }>();
  let relayMode: "success" | "reject" | "lost-ack" = "success";
  let daemonStatus: "not_found" | "broadcast" | "confirmed" | "malformed" = "not_found";
  let daemonNetwork: "mainnet" | "stagenet" = "mainnet";
  let beforeRelay: (() => void | Promise<void>) | undefined;

  const stub = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === `${FAKE_DAEMON_URL}/get_info`) {
      return new Response(
        JSON.stringify({
          status: "OK",
          nettype: daemonNetwork,
          mainnet: daemonNetwork === "mainnet",
          stagenet: daemonNetwork === "stagenet",
          testnet: false,
          height: 3_400_000,
        }),
        { status: 200 },
      );
    }
    if (url === `${FAKE_DAEMON_URL}/get_transactions`) {
      const request = JSON.parse(String(init?.body)) as { txs_hashes?: unknown };
      const requestedHash = Array.isArray(request.txs_hashes) ? request.txs_hashes[0] : null;
      if (daemonStatus === "malformed") {
        return new Response(JSON.stringify({ status: "OK", txs: [], missed_tx: [] }), {
          status: 200,
        });
      }
      if (daemonStatus === "not_found") {
        return new Response(JSON.stringify({ status: "OK", txs: [], missed_tx: [requestedHash] }), {
          status: 200,
        });
      }
      return new Response(
        JSON.stringify({
          status: "OK",
          txs: [
            {
              tx_hash: requestedHash,
              in_pool: daemonStatus === "broadcast",
              ...(daemonStatus === "confirmed" ? { block_height: 3_400_001 } : {}),
            },
          ],
          missed_tx: [],
        }),
        { status: 200 },
      );
    }
    if (url.startsWith(FAKE_DAEMON_URL)) {
      return new Response(JSON.stringify({ status: "OK", height: 3_400_000 }), { status: 200 });
    }
    if (!url.startsWith("http://monero-wallet-rpc")) {
      return realFetch(input as RequestInfo, init);
    }
    const body = JSON.parse(String(init?.body)) as {
      method: string;
      params?: Record<string, unknown>;
    };
    const params = body.params ?? {};
    rpcCalls.push({ method: body.method, params });
    const rpc = (result?: unknown, error?: { code: number; message: string }) =>
      new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: "0",
          ...(error ? { error } : { result: result ?? {} }),
        }),
        { status: 200 },
      );
    switch (body.method) {
      case "open_wallet": {
        const filename = String(params.filename);
        if (!walletFiles.has(filename)) {
          return rpc(undefined, { code: -1, message: "Failed to open wallet" });
        }
        return rpc({});
      }
      case "generate_from_keys": {
        const filename = String(params.filename);
        const address = String(params.address);
        walletFiles.set(filename, { address });
        return rpc({ address, info: "Wallet has been generated" });
      }
      case "get_address": {
        const [, entry] = [...walletFiles.entries()].at(-1) ?? [];
        return rpc({ address: entry?.address ?? "", addresses: [] });
      }
      case "refresh":
        return rpc({ blocks_fetched: 0, received_money: false });
      case "get_balance":
        return rpc({
          balance: 9_000_000_000_000,
          unlocked_balance: 8_000_000_000_000,
          blocks_to_unlock: 0,
        });
      case "get_height":
        return rpc({ height: 3_400_002 });
      case "transfer": {
        const destinations = (params.destinations ?? []) as Array<{ amount: number }>;
        const amount = destinations.reduce((total, entry) => total + Number(entry.amount), 0);
        return rpc({
          amount,
          fee: Number(SCRIPTED_FEE_PICONERO),
          tx_hash: SCRIPTED_TX_HASH,
          tx_metadata: "scripted-tx-metadata",
        });
      }
      case "relay_tx": {
        await beforeRelay?.();
        if (relayMode === "reject") {
          return rpc(undefined, { code: -13, message: "no wallet file" });
        }
        if (relayMode === "lost-ack") {
          throw new TypeError("connection closed after relay submission");
        }
        return rpc({ tx_hash: SCRIPTED_TX_HASH });
      }
      case "rescan_spent":
      case "close_wallet":
        return rpc({});
      default:
        return rpc(undefined, { code: -32601, message: `unexpected method ${body.method}` });
    }
  }) as typeof fetch;

  globalThis.fetch = stub;
  return {
    rpcCalls,
    setRelayMode: (value: typeof relayMode) => {
      relayMode = value;
    },
    setDaemonStatus: (value: typeof daemonStatus) => {
      daemonStatus = value;
    },
    setDaemonNetwork: (value: typeof daemonNetwork) => {
      daemonNetwork = value;
    },
    setBeforeRelay: (value: typeof beforeRelay) => {
      beforeRelay = value;
    },
    restore: () => {
      globalThis.fetch = realFetch;
    },
  };
}

async function makeApp() {
  const { vaultRoutes } = await import("../routes/vault");
  const app = new Hono<{ Variables: AppVariables }>();
  app.use("*", async (c, next) => {
    c.set("tenantId", TENANT_ID);
    c.set("authType", "session-jwt");
    c.set("tenantRole", "owner");
    c.set("sessionMfaVerifiedAt", Date.now());
    c.set("userId", "monero-admin");
    await next();
  });
  app.use("*", idempotencyMiddleware({ store: new MemoryIdempotencyStore(100), ttlMs: 60_000 }));
  app.route("/vault", vaultRoutes);
  return app;
}

function transferRequest(body: unknown, headers: Record<string, string> = {}) {
  return new Request(`http://localhost/vault/${AGENT_ID}/monero/transfer`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
}

describe("vault Monero transfer + balance routes", () => {
  let app: Awaited<ReturnType<typeof makeApp>>;
  let scripted: ReturnType<typeof installScriptedMoneroRpc>;
  let walletAddress = "";

  beforeAll(async () => {
    delete process.env.REDIS_URL;
    process.env.STEWARD_PGLITE_MEMORY = "true";
    process.env.STEWARD_MASTER_PASSWORD = "vault-monero-master-password";
    process.env.STEWARD_AUDIT_HMAC_KEY ??= "a".repeat(64);
    process.env.STEWARD_MONERO_WALLET_RPC_URL = FAKE_WALLET_RPC_URL;
    process.env.STEWARD_MONERO_DAEMON_URL = FAKE_DAEMON_URL;
    process.env.STEWARD_MONERO_NETWORK = "mainnet";
    scripted = installScriptedMoneroRpc();

    const { db, client } = await createPGLiteDb("memory://");
    setPGLiteOverride(db, async () => {
      await client.close();
    });
    await getDb().insert(tenants).values({
      id: TENANT_ID,
      name: "Monero Tenant",
      apiKeyHash: "hash",
    });

    const setupVault = new Vault({
      masterPassword: process.env.STEWARD_MASTER_PASSWORD,
      moneroBackend: new SetupMoneroBackend(),
    });
    for (const agentId of [
      AGENT_ID,
      NO_POLICY_AGENT_ID,
      WRONG_CHAIN_AGENT_ID,
      SPEND_LIMIT_AGENT_ID,
      FROZEN_AGENT_ID,
    ]) {
      await setupVault.createAgent(TENANT_ID, agentId, `Agent ${agentId}`);
      const wallet = await setupVault.createWallet({
        tenantId: TENANT_ID,
        agentId,
        chainType: "monero",
      });
      if (agentId === AGENT_ID) walletAddress = wallet.address;
    }

    await getDb()
      .insert(policies)
      .values([
        {
          id: `${AGENT_ID}-monero-raw-signing`,
          agentId: AGENT_ID,
          type: "raw-signing-chain",
          enabled: true,
          config: { allowedChains: ["monero"], allowedCurves: ["ed25519"] },
        },
        {
          id: `${AGENT_ID}-monero-addresses`,
          agentId: AGENT_ID,
          type: "approved-addresses",
          enabled: true,
          config: { addresses: [allowedRecipient], mode: "whitelist" },
        },
        {
          id: `${WRONG_CHAIN_AGENT_ID}-raw-signing`,
          agentId: WRONG_CHAIN_AGENT_ID,
          type: "raw-signing-chain",
          enabled: true,
          config: { allowedChains: ["sui"], allowedCurves: ["ed25519"] },
        },
        {
          id: `${SPEND_LIMIT_AGENT_ID}-raw-signing`,
          agentId: SPEND_LIMIT_AGENT_ID,
          type: "raw-signing-chain",
          enabled: true,
          config: { allowedChains: ["monero"], allowedCurves: ["ed25519"] },
        },
        {
          // 0.000001 XMR per tx: every scripted transfer amount exceeds this.
          id: `${SPEND_LIMIT_AGENT_ID}-spend-limit`,
          agentId: SPEND_LIMIT_AGENT_ID,
          type: "spending-limit",
          enabled: true,
          config: { maxPerTx: "1000000" },
        },
        {
          id: `${FROZEN_AGENT_ID}-raw-signing`,
          agentId: FROZEN_AGENT_ID,
          type: "raw-signing-chain",
          enabled: true,
          config: { allowedChains: ["monero"], allowedCurves: ["ed25519"] },
        },
      ]);
    await getDb().insert(vaultSigningFreezes).values({
      tenantId: TENANT_ID,
      scopeType: "agent",
      agentId: FROZEN_AGENT_ID,
      reason: "test freeze",
      createdByType: "user",
      createdById: "monero-admin",
    });

    app = await makeApp();
  }, 120_000);

  beforeEach(() => {
    scripted.setRelayMode("success");
    scripted.setDaemonStatus("not_found");
    scripted.setDaemonNetwork("mainnet");
    scripted.setBeforeRelay(undefined);
  });

  afterAll(async () => {
    scripted.restore();
    await closeDb();
    delete process.env.STEWARD_PGLITE_MEMORY;
    delete process.env.STEWARD_MASTER_PASSWORD;
    delete process.env.STEWARD_MONERO_WALLET_RPC_URL;
    delete process.env.STEWARD_MONERO_DAEMON_URL;
    delete process.env.STEWARD_MONERO_NETWORK;
    if (ORIGINAL_REDIS_URL === undefined) delete process.env.REDIS_URL;
    else process.env.REDIS_URL = ORIGINAL_REDIS_URL;
  });

  it("returns the wallet balance with piconero string amounts", async () => {
    const res = await app.request(
      `http://localhost/vault/${AGENT_ID}/monero/balance?walletScope=${encodeURIComponent(SCOPE)}`,
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      ok: boolean;
      data: { balancePiconero: string; unlockedPiconero: string; walletAddress: string };
    };
    expect(body.ok).toBe(true);
    expect(body.data.balancePiconero).toBe("9000000000000");
    expect(body.data.unlockedPiconero).toBe("8000000000000");
    expect(body.data.walletAddress).toBe(walletAddress);
  });

  it("rejects a malformed balance walletScope", async () => {
    const res = await app.request(
      `http://localhost/vault/${AGENT_ID}/monero/balance?walletScope=bitcoin:mainnet:0`,
    );
    expect(res.status).toBe(400);
  });

  it("requires an Idempotency-Key header", async () => {
    const res = await app.request(
      transferRequest({
        walletScope: SCOPE,
        destinations: [{ address: allowedRecipient, amountPiconero: "1000000000" }],
      }),
    );
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: string };
    expect(body.error).toContain("Idempotency-Key");
  });

  it("rejects invalid destinations before any policy or RPC work", async () => {
    const badAddress = await app.request(
      transferRequest(
        {
          walletScope: SCOPE,
          destinations: [{ address: "not-an-address", amountPiconero: "1000000000" }],
        },
        { "Idempotency-Key": crypto.randomUUID() },
      ),
    );
    expect(badAddress.status).toBe(400);

    const wrongNetwork = await app.request(
      transferRequest(
        {
          walletScope: SCOPE,
          destinations: [{ address: stagenetRecipient, amountPiconero: "1000000000" }],
        },
        { "Idempotency-Key": crypto.randomUUID() },
      ),
    );
    expect(wrongNetwork.status).toBe(400);
    const wrongNetworkBody = (await wrongNetwork.json()) as { error: string };
    expect(wrongNetworkBody.error).toContain("stagenet");

    const zeroAmount = await app.request(
      transferRequest(
        {
          walletScope: SCOPE,
          destinations: [{ address: allowedRecipient, amountPiconero: "0" }],
        },
        { "Idempotency-Key": crypto.randomUUID() },
      ),
    );
    expect(zeroAmount.status).toBe(400);

    const badPriority = await app.request(
      transferRequest(
        {
          walletScope: SCOPE,
          destinations: [{ address: allowedRecipient, amountPiconero: "1000000000" }],
          priority: 9,
        },
        { "Idempotency-Key": crypto.randomUUID() },
      ),
    );
    expect(badPriority.status).toBe(400);
  });

  it("requires an enabled raw-signing-chain policy (403 without one)", async () => {
    const res = await app.request(
      new Request(`http://localhost/vault/${NO_POLICY_AGENT_ID}/monero/transfer`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() },
        body: JSON.stringify({
          walletScope: SCOPE,
          destinations: [{ address: allowedRecipient, amountPiconero: "1000000000" }],
        }),
      }),
    );
    expect(res.status).toBe(403);
    const body = (await res.json()) as { error: string };
    expect(body.error).toContain("raw-signing-chain");
  });

  it("denies transfer when the raw-signing-chain policy does not allow monero", async () => {
    const res = await app.request(
      new Request(`http://localhost/vault/${WRONG_CHAIN_AGENT_ID}/monero/transfer`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() },
        body: JSON.stringify({
          walletScope: SCOPE,
          destinations: [{ address: allowedRecipient, amountPiconero: "1000000000" }],
        }),
      }),
    );
    expect(res.status).toBe(403);
    const body = (await res.json()) as { error: string };
    expect(body.error).toContain("rejected by policy");
  });

  it("denies transfers above a piconero spending limit", async () => {
    const res = await app.request(
      new Request(`http://localhost/vault/${SPEND_LIMIT_AGENT_ID}/monero/transfer`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() },
        body: JSON.stringify({
          walletScope: SCOPE,
          destinations: [{ address: allowedRecipient, amountPiconero: "1000000000000" }],
        }),
      }),
    );
    expect(res.status).toBe(403);
  });

  it("denies non-whitelisted destinations and never relays", async () => {
    const relayCountBefore = scripted.rpcCalls.filter((call) => call.method === "relay_tx").length;
    const res = await app.request(
      transferRequest(
        {
          walletScope: SCOPE,
          destinations: [{ address: deniedRecipient, amountPiconero: "1000000000" }],
        },
        { "Idempotency-Key": crypto.randomUUID() },
      ),
    );
    expect(res.status).toBe(403);
    const relayCountAfter = scripted.rpcCalls.filter((call) => call.method === "relay_tx").length;
    expect(relayCountAfter).toBe(relayCountBefore);
  });

  it("blocks transfers for a frozen agent with 423", async () => {
    const res = await app.request(
      new Request(`http://localhost/vault/${FROZEN_AGENT_ID}/monero/transfer`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() },
        body: JSON.stringify({
          walletScope: SCOPE,
          destinations: [{ address: allowedRecipient, amountPiconero: "1000000000" }],
        }),
      }),
    );
    expect(res.status).toBe(423);
  });

  it("enforces the configured fee ceiling", async () => {
    process.env.STEWARD_MAX_MONERO_FEE_PICONERO = "1000"; // below scripted 25000000
    try {
      const res = await app.request(
        transferRequest(
          {
            walletScope: SCOPE,
            destinations: [{ address: allowedRecipient, amountPiconero: "1000000000" }],
          },
          { "Idempotency-Key": crypto.randomUUID() },
        ),
      );
      expect(res.status).toBe(403);
      const body = (await res.json()) as { error: string };
      expect(body.error).toContain("fee exceeds");
    } finally {
      delete process.env.STEWARD_MAX_MONERO_FEE_PICONERO;
    }
  });

  it("rolls back the recovery anchor and never relays when its required audit fails", async () => {
    const suffix = Date.now().toString(36);
    const functionName = `fail_monero_anchor_audit_${suffix}`;
    const triggerName = `fail_monero_anchor_audit_${suffix}`;
    const rowCountBefore = (await getDb().select().from(transactions)).length;
    const relayCountBefore = scripted.rpcCalls.filter((call) => call.method === "relay_tx").length;
    try {
      await getDb().execute(
        sql.raw(`
        CREATE FUNCTION ${functionName}() RETURNS trigger AS $$
        BEGIN
          IF NEW.action = 'vault.monero_transfer.authorized' THEN
            RAISE EXCEPTION 'forced monero anchor audit failure';
          END IF;
          RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
      `),
      );
      await getDb().execute(
        sql.raw(`
        CREATE TRIGGER ${triggerName}
        BEFORE INSERT ON audit_events
        FOR EACH ROW EXECUTE FUNCTION ${functionName}()
      `),
      );
      const response = await app.request(
        transferRequest(
          {
            walletScope: SCOPE,
            destinations: [{ address: allowedRecipient, amountPiconero: "1900000000" }],
          },
          { "Idempotency-Key": `monero-audit-failure-${suffix}` },
        ),
      );
      expect(response.status).toBe(500);
      expect((await getDb().select().from(transactions)).length).toBe(rowCountBefore);
      expect(scripted.rpcCalls.filter((call) => call.method === "relay_tx").length).toBe(
        relayCountBefore,
      );
    } finally {
      await getDb().execute(sql.raw(`DROP TRIGGER IF EXISTS ${triggerName} ON audit_events`));
      await getDb().execute(sql.raw(`DROP FUNCTION IF EXISTS ${functionName}()`));
    }
  });

  it("transfers happy-path: two-phase flow, transactions row, un-prefixed tx hash", async () => {
    const referenceId = `monero-ref-${Date.now()}`;
    const res = await app.request(
      transferRequest(
        {
          walletScope: SCOPE,
          destinations: [{ address: allowedRecipient, amountPiconero: "2000000000000" }],
          priority: 1,
          referenceId,
        },
        { "Idempotency-Key": crypto.randomUUID() },
      ),
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      ok: boolean;
      data: {
        transactionId: string;
        txHash: string;
        feePiconero: string;
        amountPiconero: string;
        totalPiconero: string;
        network: string;
      };
    };
    expect(body.ok).toBe(true);
    expect(body.data.txHash).toBe(SCRIPTED_TX_HASH);
    expect(body.data.txHash.startsWith("0x")).toBe(false);
    expect(body.data.feePiconero).toBe(SCRIPTED_FEE_PICONERO.toString());
    expect(body.data.amountPiconero).toBe("2000000000000");
    expect(body.data.totalPiconero).toBe((2_000_000_000_000n + SCRIPTED_FEE_PICONERO).toString());
    expect(body.data.network).toBe("mainnet");

    // Two-phase order: transfer (do_not_relay) strictly before relay_tx.
    const methods = scripted.rpcCalls.map((call) => call.method);
    const transferIndex = methods.lastIndexOf("transfer");
    const relayIndex = methods.lastIndexOf("relay_tx");
    expect(transferIndex).toBeGreaterThan(-1);
    expect(relayIndex).toBeGreaterThan(transferIndex);
    const transferCall = scripted.rpcCalls[transferIndex];
    expect(transferCall.params.do_not_relay).toBe(true);
    // relay_tx requires the signing wallet open in wallet-rpc (-13 otherwise):
    // the relay session must re-open the wallet after prepare closed it.
    const reopenIndex = methods.slice(transferIndex).lastIndexOf("open_wallet") + transferIndex;
    expect(reopenIndex).toBeGreaterThan(transferIndex);
    expect(reopenIndex).toBeLessThan(relayIndex);

    const [row] = await getDb()
      .select()
      .from(transactions)
      .where(eq(transactions.id, body.data.transactionId));
    expect(row).toBeDefined();
    expect(row.actionType).toBe("monero_transfer");
    expect(row.chainId).toBe(301);
    expect(row.status).toBe("broadcast");
    expect(row.txHash).toBe(SCRIPTED_TX_HASH);
    expect(row.value).toBe(body.data.totalPiconero);

    // referenceId dedupe: identical reference returns the same transaction.
    const dedupe = await app.request(
      transferRequest(
        {
          walletScope: SCOPE,
          destinations: [{ address: allowedRecipient, amountPiconero: "2000000000000" }],
          priority: 1,
          referenceId,
        },
        { "Idempotency-Key": crypto.randomUUID() },
      ),
    );
    expect(dedupe.status).toBe(200);
    const dedupeBody = (await dedupe.json()) as {
      ok: boolean;
      data: { transactionId: string; deduplicated?: boolean };
    };
    expect(dedupeBody.data.transactionId).toBe(body.data.transactionId);
    expect(dedupeBody.data.deduplicated).toBe(true);
  });

  it("anchors before relay, survives a lost acknowledgement, and never relays the same key twice", async () => {
    const idempotencyKey = `monero-lost-ack-${Date.now()}`;
    const requestBody = {
      walletScope: SCOPE,
      destinations: [{ address: allowedRecipient, amountPiconero: "3000000000" }],
      priority: 2,
    };
    let anchoredTransactionId = "";
    scripted.setBeforeRelay(async () => {
      const [anchor] = await getDb()
        .select()
        .from(transactions)
        .where(eq(transactions.status, "approved"));
      expect(anchor).toBeDefined();
      expect(anchor.status).toBe("approved");
      expect(JSON.stringify(anchor.actionPayload)).not.toContain("scripted-tx-metadata");
      anchoredTransactionId = anchor.id;
    });
    scripted.setRelayMode("lost-ack");
    const relayCountBefore = scripted.rpcCalls.filter((call) => call.method === "relay_tx").length;
    const first = await app.request(
      transferRequest(requestBody, { "Idempotency-Key": idempotencyKey }),
    );
    expect(first.status).toBe(202);
    const firstBody = (await first.json()) as {
      data: { transactionId: string; txHash: string; status: string };
    };
    expect(firstBody.data.transactionId).toBe(anchoredTransactionId);
    expect(firstBody.data.txHash).toBe(SCRIPTED_TX_HASH);
    expect(firstBody.data.status).toBe("outcome_unknown");

    scripted.setBeforeRelay(undefined);
    scripted.setRelayMode("success");
    const restartedApp = await makeApp();
    const replay = await restartedApp.request(
      transferRequest(requestBody, { "Idempotency-Key": idempotencyKey }),
    );
    expect(replay.status).toBe(202);
    const replayBody = (await replay.json()) as { data: { transactionId: string } };
    expect(replayBody.data.transactionId).toBe(anchoredTransactionId);
    expect(scripted.rpcCalls.filter((call) => call.method === "relay_tx").length).toBe(
      relayCountBefore + 1,
    );

    const mismatch = await restartedApp.request(
      transferRequest(
        {
          ...requestBody,
          destinations: [{ address: allowedRecipient, amountPiconero: "3000000001" }],
        },
        { "Idempotency-Key": idempotencyKey },
      ),
    );
    expect(mismatch.status).toBe(409);
  });

  it("retries post-terminal effects by the same key without a second relay", async () => {
    const idempotencyKey = `monero-effects-${Date.now()}`;
    const requestBody = {
      walletScope: SCOPE,
      destinations: [{ address: allowedRecipient, amountPiconero: "3500000000" }],
    };
    const relayCountBefore = scripted.rpcCalls.filter((call) => call.method === "relay_tx").length;
    scripted.setBeforeRelay(() => {
      process.env.REDIS_URL = "redis://configured-but-unavailable.invalid:6379";
    });
    try {
      const first = await app.request(
        transferRequest(requestBody, { "Idempotency-Key": idempotencyKey }),
      );
      expect(first.status).toBe(202);
      const firstBody = (await first.json()) as {
        data: { transactionId: string; status: string };
      };
      expect(firstBody.data.status).toBe("broadcast");
      delete process.env.REDIS_URL;
      scripted.setBeforeRelay(undefined);

      const retry = await app.request(
        transferRequest(requestBody, { "Idempotency-Key": idempotencyKey }),
      );
      expect(retry.status).toBe(200);
      const [row] = await getDb()
        .select()
        .from(transactions)
        .where(eq(transactions.id, firstBody.data.transactionId));
      expect(row.actionPayload).toMatchObject({ recoveryEffectsState: "complete" });
      expect(scripted.rpcCalls.filter((call) => call.method === "relay_tx").length).toBe(
        relayCountBefore + 1,
      );
    } finally {
      delete process.env.REDIS_URL;
      scripted.setBeforeRelay(undefined);
    }
  });

  it("reconciles by exact daemon evidence without a second relay or duplicate terminal transition", async () => {
    const idempotencyKey = `monero-reconcile-${crypto.randomUUID()}`;
    scripted.setRelayMode("lost-ack");
    const relayCountBefore = scripted.rpcCalls.filter((call) => call.method === "relay_tx").length;
    const relayed = await app.request(
      transferRequest(
        {
          walletScope: SCOPE,
          destinations: [{ address: allowedRecipient, amountPiconero: "3750000000" }],
        },
        { "Idempotency-Key": idempotencyKey },
      ),
    );
    expect(relayed.status).toBe(202);
    const relayedBody = (await relayed.json()) as { data: { transactionId: string } };
    const transactionId = relayedBody.data.transactionId;
    scripted.setRelayMode("success");

    scripted.setDaemonNetwork("stagenet");
    const wrongNetwork = await app.request(
      `http://localhost/vault/${AGENT_ID}/monero/transactions/${transactionId}/reconcile`,
      { method: "POST" },
    );
    expect(wrongNetwork.status).toBe(503);
    scripted.setDaemonNetwork("mainnet");
    scripted.setDaemonStatus("malformed");
    const malformed = await app.request(
      `http://localhost/vault/${AGENT_ID}/monero/transactions/${transactionId}/reconcile`,
      { method: "POST" },
    );
    expect(malformed.status).toBe(503);

    scripted.setDaemonStatus("not_found");
    const absent = await app.request(
      `http://localhost/vault/${AGENT_ID}/monero/transactions/${transactionId}/reconcile`,
      { method: "POST" },
    );
    expect(absent.status).toBe(202);

    scripted.setDaemonStatus("confirmed");
    const confirmed = await app.request(
      `http://localhost/vault/${AGENT_ID}/monero/transactions/${transactionId}/reconcile`,
      { method: "POST" },
    );
    expect(confirmed.status).toBe(200);
    const confirmedBody = (await confirmed.json()) as { data: { status: string } };
    expect(confirmedBody.data.status).toBe("confirmed");
    const replay = await app.request(
      `http://localhost/vault/${AGENT_ID}/monero/transactions/${transactionId}/reconcile`,
      { method: "POST" },
    );
    expect(replay.status).toBe(200);
    expect(scripted.rpcCalls.filter((call) => call.method === "relay_tx").length).toBe(
      relayCountBefore + 1,
    );
    const [persisted] = await getDb()
      .select()
      .from(transactions)
      .where(eq(transactions.id, transactionId));
    expect(persisted.status).toBe("confirmed");
    scripted.setDaemonStatus("not_found");
    scripted.setDaemonNetwork("mainnet");
  });

  it("persists an explicit relay rejection and does not retry it", async () => {
    const idempotencyKey = `monero-rejected-${Date.now()}`;
    const requestBody = {
      walletScope: SCOPE,
      destinations: [{ address: allowedRecipient, amountPiconero: "4000000000" }],
    };
    scripted.setRelayMode("reject");
    const relayCountBefore = scripted.rpcCalls.filter((call) => call.method === "relay_tx").length;
    const rejected = await app.request(
      transferRequest(requestBody, { "Idempotency-Key": idempotencyKey }),
    );
    expect(rejected.status).toBe(502);
    scripted.setRelayMode("success");
    const replay = await app.request(
      transferRequest(requestBody, { "Idempotency-Key": idempotencyKey }),
    );
    expect(replay.status).toBe(409);
    expect(scripted.rpcCalls.filter((call) => call.method === "relay_tx").length).toBe(
      relayCountBefore + 1,
    );
  });

  it("rejects raw-digest signing for monero (transfer-intent capability)", async () => {
    // Opt into the unsafe raw-digest surface so the request reaches the
    // per-chain capability guard — which must still reject monero.
    process.env.STEWARD_ALLOW_UNSAFE_RAW_SIGNING = "true";
    process.env.STEWARD_ALLOW_VAULT_UNSAFE_RAW_SIGNING = "true";
    try {
      const res = await app.request(
        new Request(`http://localhost/vault/${AGENT_ID}/sign-raw-digest`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            chain: "monero",
            curve: "ed25519",
            payloadHex: `0x${"11".repeat(32)}`,
          }),
        }),
      );
      expect(res.status).toBe(400);
      const body = (await res.json()) as { error: string };
      expect(body.error).toContain("does not support raw-digest signing");
    } finally {
      delete process.env.STEWARD_ALLOW_UNSAFE_RAW_SIGNING;
      delete process.env.STEWARD_ALLOW_VAULT_UNSAFE_RAW_SIGNING;
    }
  });
});
