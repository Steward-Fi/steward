/**
 * Signed-message refusals for Ethereum (`/auth/verify`) and Solana
 * (`/auth/verify/solana`) sign-in. Messages are signed with real keys, and the
 * contract-wallet fallback talks to a local RPC stub.
 */
import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout } from "bun:test";
import { generateKeyPairSync, sign } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { closeDb, getDb, tenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import bs58 from "bs58";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";

setDefaultTimeout(60_000);

const DOMAIN = "app.example.test";
const TENANT_ID = "wallet-sign-in-tenant";
const MINUTE = 60_000;
const ENV = ["STEWARD_PGLITE_MEMORY", "APP_URL", "SIWE_ALLOWED_DOMAINS", "SIWE_RPC_1"] as const;
const savedEnv = new Map(ENV.map((name) => [name, process.env[name]]));

let authRoutes: typeof import("../routes/auth").authRoutes;
let rpcCalls = 0;

const rpc = createServer(async (request, response) => {
  rpcCalls += 1;
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(chunk as Buffer);
  const { id } = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { id: number };
  response.setHeader("content-type", "application/json");
  response.end(JSON.stringify({ jsonrpc: "2.0", id, result: "0x" }));
});

beforeAll(async () => {
  process.env.STEWARD_PGLITE_MEMORY = "true";
  process.env.SIWE_ALLOWED_DOMAINS = DOMAIN;
  await new Promise<void>((resolve) => rpc.listen(0, "127.0.0.1", resolve));
  process.env.SIWE_RPC_1 = `http://127.0.0.1:${(rpc.address() as AddressInfo).port}`;
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => {
    await client.close();
  });
  await getDb().insert(tenants).values({ id: TENANT_ID, name: TENANT_ID, apiKeyHash: "hash" });
  ({ authRoutes } = await import("../routes/auth"));
});

afterAll(async () => {
  rpc.closeAllConnections();
  await new Promise((resolve) => rpc.close(resolve));
  await closeDb();
  for (const [name, value] of savedEnv) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

async function nonce(tenantId?: string): Promise<string> {
  const res = await authRoutes.request("/nonce", {
    headers: {
      origin: `https://${DOMAIN}`,
      ...(tenantId ? { "X-Steward-Tenant": tenantId } : {}),
    },
  });
  expect(res.status).toBe(200);
  return ((await res.json()) as { nonce: string }).nonce;
}

type Fields = {
  uri?: string;
  chainId?: string;
  version?: string;
  expirationTime?: string;
  notBefore?: string;
};

function message(kind: "Ethereum" | "Solana", account: string, value: string, fields: Fields = {}) {
  return [
    `${DOMAIN} wants you to sign in with your ${kind} account:`,
    account,
    "",
    "Sign in",
    "",
    `URI: ${fields.uri ?? `https://${DOMAIN}`}`,
    `Version: ${fields.version ?? "1"}`,
    `Chain ID: ${fields.chainId ?? (kind === "Ethereum" ? "1" : "mainnet")}`,
    `Nonce: ${value}`,
    `Issued At: ${new Date().toISOString()}`,
    ...(fields.expirationTime ? [`Expiration Time: ${fields.expirationTime}`] : []),
    ...(fields.notBefore ? [`Not Before: ${fields.notBefore}`] : []),
  ].join("\n");
}

async function post(path: string, body: unknown, headers: Record<string, string> = {}) {
  const res = await authRoutes.request(path, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
  const json = (await res.json()) as { token?: string; error?: string };
  return { status: res.status, token: json.token, error: json.error };
}

const fromNow = (ms: number) => new Date(Date.now() + ms).toISOString();

describe("Ethereum sign-in", () => {
  const account = privateKeyToAccount(generatePrivateKey());
  const signIn = async (text: string, headers?: Record<string, string>, signer = account) =>
    post(
      "/verify",
      { message: text, signature: await signer.signMessage({ message: text }) },
      headers,
    );

  it("accepts a valid message once and refuses its replay", async () => {
    const text = message("Ethereum", account.address, await nonce());
    const first = await signIn(text);
    expect(first.status).toBe(200);
    expect(first.token).toBeString();
    expect(await signIn(text)).toEqual({
      status: 401,
      token: undefined,
      error: "Invalid or expired nonce",
    });
  });

  it("refuses an expired message and one that is not valid yet", async () => {
    const expired = message("Ethereum", account.address, await nonce(), {
      expirationTime: fromNow(-MINUTE),
    });
    const early = message("Ethereum", account.address, await nonce(), {
      notBefore: fromNow(10 * MINUTE),
    });
    for (const text of [expired, early]) {
      const result = await signIn(text);
      expect(result.status).toBe(401);
      expect(result.token).toBeUndefined();
      expect(result.error).not.toBe("Invalid signature");
    }
  });

  it("refuses a signature from another key after the contract-wallet check also fails", async () => {
    const before = rpcCalls;
    const text = message("Ethereum", account.address, await nonce());
    const other = privateKeyToAccount(generatePrivateKey());
    expect(await signIn(text, undefined, other)).toEqual({
      status: 401,
      token: undefined,
      error: "Invalid signature",
    });
    expect(rpcCalls).toBeGreaterThan(before);
  });

  it("refuses a nonce issued for a tenant when the tenant is missing or different", async () => {
    for (const headers of [{}, { "X-Steward-Tenant": "wallet-sign-in-other" }]) {
      const text = message("Ethereum", account.address, await nonce(TENANT_ID));
      expect(await signIn(text, headers as Record<string, string>)).toEqual({
        status: 401,
        token: undefined,
        error: "Nonce tenant does not match verification tenant",
      });
    }
  });
});

describe("Solana sign-in", () => {
  function keypair() {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const { x } = publicKey.export({ format: "jwk" });
    return { privateKey, address: bs58.encode(Buffer.from(x as string, "base64url")) };
  }
  const wallet = keypair();
  const signIn = (
    text: string,
    { signer = wallet, publicKey = wallet.address, signed = text } = {},
  ) =>
    post("/verify/solana", {
      message: text,
      publicKey,
      signature: bs58.encode(sign(null, Buffer.from(signed, "utf8"), signer.privateKey)),
    });

  it("accepts a valid message once and refuses its replay", async () => {
    const text = message("Solana", wallet.address, await nonce());
    const first = await signIn(text);
    expect(first.status).toBe(200);
    expect(first.token).toBeString();
    expect(await signIn(text)).toEqual({
      status: 401,
      token: undefined,
      error: "Invalid or expired nonce",
    });
  });

  it("refuses a public key that is not the one in the message", async () => {
    const attacker = keypair();
    const text = message("Solana", wallet.address, await nonce());
    expect(await signIn(text, { signer: attacker, publicKey: attacker.address })).toEqual({
      status: 401,
      token: undefined,
      error: "publicKey does not match signed message",
    });
  });

  it("refuses a signature from another key or over different text", async () => {
    const forged = message("Solana", wallet.address, await nonce());
    const altered = message("Solana", wallet.address, await nonce());
    for (const result of [
      await signIn(forged, { signer: keypair() }),
      await signIn(altered, { signed: altered.replace("Sign in\n", "Sign out\n") }),
    ]) {
      expect(result).toEqual({ status: 401, token: undefined, error: "Invalid signature" });
    }
  });

  const beforeNonce: Array<{ name: string; fields: () => Fields; error: string }> = [
    {
      name: "a URI on another host",
      fields: () => ({ uri: "https://other.example.test" }),
      error: "SIWS uri must match the signed domain",
    },
    {
      name: "an unknown chain id",
      fields: () => ({ chainId: "1" }),
      error: "SIWS chainId must be one of: solana, mainnet, devnet",
    },
    {
      name: "another version",
      fields: () => ({ version: "2" }),
      error: 'SIWS version must be "1"',
    },
    {
      name: "an expired message",
      fields: () => ({ expirationTime: fromNow(-MINUTE) }),
      error: "Message expired",
    },
    {
      name: "a message that is not valid yet",
      fields: () => ({ notBefore: fromNow(MINUTE) }),
      error: "Message not yet valid",
    },
  ];
  for (const { name, fields, error } of beforeNonce) {
    it(`refuses ${name} without spending the nonce`, async () => {
      const value = await nonce();
      expect(await signIn(message("Solana", wallet.address, value, fields()))).toEqual({
        status: 401,
        token: undefined,
        error,
      });
      expect((await signIn(message("Solana", wallet.address, value))).status).toBe(200);
    });
  }
});
