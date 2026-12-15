import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { signAccessToken } from "@stwd/auth";
import {
  agents,
  agentWallets,
  encryptedChainKeys,
  encryptedKeys,
  executionAuthorizationNonces,
  getDb,
  policies,
  tenants,
  transactions,
  users,
  userTenants,
  vaultSigningFreezes,
} from "@stwd/db";
import {
  AWS_KMS_EXTERNAL_CUSTODY_PROVIDER_ID,
  AwsKmsExternalKeyCustodyProvider,
  type AwsKmsSigningClientLike,
  BackendBindingMismatchError,
  type ExternalKeyCustodyProvider,
  GovernedVault,
  GovernedVaultError,
  Vault,
} from "@stwd/vault";
import { eq } from "drizzle-orm";
import { type Address, getAddress, type Hex, hashTypedData, recoverAddress } from "viem";
import { generatePrivateKey, privateKeyToAccount, sign as signEcdsa } from "viem/accounts";
import {
  cleanupAgentBehaviorTestDatabase,
  setupAgentBehaviorTestDatabase,
  USING_REAL_POSTGRES,
} from "./agent-behavior-test-database";

const KMS_REGION = "us-east-1";
const KMS_KEY_ARN = "arn:aws:kms:us-east-1:123456789012:key/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const SECP256K1_SPKI_PREFIX = Uint8Array.from([
  0x30, 0x56, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
  0x81, 0x04, 0x00, 0x0a, 0x03, 0x42, 0x00,
]);

function hexToBytes(value: Hex): Uint8Array {
  const out = new Uint8Array((value.length - 2) / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(value.slice(2 + i * 2, 4 + i * 2), 16);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): Hex {
  return `0x${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

function encodeDerInt(hex: Hex): Uint8Array {
  const raw = hexToBytes(hex);
  let start = 0;
  while (start < raw.length - 1 && raw[start] === 0) start += 1;
  const trimmed = raw.slice(start);
  const padded = (trimmed[0] & 0x80) !== 0 ? Uint8Array.from([0, ...trimmed]) : trimmed;
  return Uint8Array.from([0x02, padded.length, ...padded]);
}

function encodeDerSignature(r: Hex, s: Hex): Uint8Array {
  const rPart = encodeDerInt(r);
  const sPart = encodeDerInt(s);
  return Uint8Array.from([0x30, rPart.length + sPart.length, ...rPart, ...sPart]);
}

function spkiForPublicKeyHex(publicKey: Hex): Uint8Array {
  const pub = hexToBytes(publicKey);
  const spki = new Uint8Array(SECP256K1_SPKI_PREFIX.length + pub.length);
  spki.set(SECP256K1_SPKI_PREFIX, 0);
  spki.set(pub, SECP256K1_SPKI_PREFIX.length);
  return spki;
}

class MockAwsKms implements AwsKmsSigningClientLike {
  private readonly publicKey: Hex;

  constructor(private readonly privateKey: Hex) {
    this.publicKey = privateKeyToAccount(privateKey).publicKey;
  }

  async send(command: unknown): Promise<unknown> {
    const cmd = command as { commandName: string; input: { Message?: Uint8Array } };
    if (cmd.commandName === "GetPublicKeyCommand") {
      return {
        KeyId: KMS_KEY_ARN,
        PublicKey: spkiForPublicKeyHex(this.publicKey),
        KeySpec: "ECC_SECG_P256K1",
        KeyUsage: "SIGN_VERIFY",
        SigningAlgorithms: ["ECDSA_SHA_256"],
      };
    }
    if (cmd.commandName === "SignCommand") {
      const sig = await signEcdsa({
        hash: bytesToHex(cmd.input.Message!),
        privateKey: this.privateKey,
      });
      return {
        KeyId: KMS_KEY_ARN,
        Signature: encodeDerSignature(sig.r, sig.s),
        SigningAlgorithm: "ECDSA_SHA_256",
      };
    }
    throw new Error(`Unexpected KMS command: ${cmd.commandName}`);
  }
}

const TENANT_ID = `gov-td-${crypto.randomUUID().slice(0, 8)}`;
const USER_ID = crypto.randomUUID();
const LOCAL_AGENT_ID = `local-td-${crypto.randomUUID().slice(0, 8)}`;
const KMS_AGENT_ID = `kms-td-${crypto.randomUUID().slice(0, 8)}`;
const VERIFYING_CONTRACT = getAddress("0x2222222222222222222222222222222222222222");

let app: typeof import("../app").app;
let vault: typeof import("../services/context").vault;
let withVaultOverrideForTests: typeof import("../services/context")._withVaultOverrideForTests;
let kmsVault: Vault;
let mintExecutionAuthorization: typeof import("../services/execution-authorization").mintExecutionAuthorization;
let consumeExecutionAuthorization: typeof import("../services/execution-authorization").consumeExecutionAuthorization;
let executionPayloadDigestForTypedData: typeof import("../services/execution-authorization").executionPayloadDigestForTypedData;
let adminToken: string;
let kmsPrivateKey: Hex;
let kmsAddress: Address;

const TYPED_DATA_PAYLOAD = {
  domain: {
    name: "InstitutionalVault",
    version: "1",
    chainId: 8453,
    verifyingContract: VERIFYING_CONTRACT,
  },
  types: {
    Order: [
      { name: "recipient", type: "address" },
      { name: "amount", type: "uint256" },
    ],
  },
  primaryType: "Order",
  value: {
    recipient: getAddress("0x000000000000000000000000000000000000beef"),
    amount: "500000000",
  },
};

beforeAll(async () => {
  process.env.STEWARD_MASTER_PASSWORD ||= "test-master-password-governed-td";
  process.env.STEWARD_JWT_SECRET ||= "test-jwt-secret-governed-typed-data-32bytes-minimum";
  process.env.STEWARD_EXECUTION_AUTH_SECRET ||= "2".repeat(64);
  process.env.STEWARD_AUDIT_HMAC_KEY ||= "test-audit-hmac-key-must-be-at-least-32-bytes-long";
  await setupAgentBehaviorTestDatabase();

  const appMod = await import("../app");
  const ctxMod = await import("../services/context");
  const execAuthMod = await import("../services/execution-authorization");
  app = appMod.app;
  vault = ctxMod.vault;
  withVaultOverrideForTests = ctxMod._withVaultOverrideForTests;
  mintExecutionAuthorization = execAuthMod.mintExecutionAuthorization;
  consumeExecutionAuthorization = execAuthMod.consumeExecutionAuthorization;
  executionPayloadDigestForTypedData = execAuthMod.executionPayloadDigestForTypedData;

  kmsPrivateKey = generatePrivateKey();
  kmsAddress = getAddress(privateKeyToAccount(kmsPrivateKey).address);
  const kmsProvider: ExternalKeyCustodyProvider = new AwsKmsExternalKeyCustodyProvider({
    client: new MockAwsKms(kmsPrivateKey),
    region: KMS_REGION,
  });
  kmsVault = new Vault({
    masterPassword: process.env.STEWARD_MASTER_PASSWORD!,
    externalKeyCustodyProvider: kmsProvider,
  });

  const db = getDb();
  await db.insert(tenants).values({
    id: TENANT_ID,
    name: "Governed Typed Data Test",
    apiKeyHash: "a".repeat(64),
  });
  await db.insert(users).values({
    id: USER_ID,
    email: `gov-td-${TENANT_ID}@example.test`,
    emailVerified: true,
  });
  await db.insert(userTenants).values({
    userId: USER_ID,
    tenantId: TENANT_ID,
    role: "admin",
  });
  adminToken = await signAccessToken({
    userId: USER_ID,
    tenantId: TENANT_ID,
    email: `gov-td-${TENANT_ID}@example.test`,
    mfaVerifiedAt: Date.now(),
  });

  // 1. Local-vault agent with explicit typed-data policy
  await vault.createAgent(TENANT_ID, LOCAL_AGENT_ID, "Local Typed Data Agent");
  await db.insert(policies).values({
    id: `pol-local-${TENANT_ID}`,
    agentId: LOCAL_AGENT_ID,
    type: "typed-data",
    enabled: true,
    config: {
      verifyingContractAllowlist: [VERIFYING_CONTRACT],
      allowedChainIds: [8453],
      allowedDomainNames: ["InstitutionalVault"],
      allowedPrimaryTypes: ["Order"],
    },
  });

  // 2. External AWS KMS v2 agent (remove local key rows and register external KMS handle)
  await vault.createAgent(TENANT_ID, KMS_AGENT_ID, "AWS KMS v2 Agent");
  await db.delete(encryptedChainKeys).where(eq(encryptedChainKeys.agentId, KMS_AGENT_ID));
  await db.delete(encryptedKeys).where(eq(encryptedKeys.agentId, KMS_AGENT_ID));
  await db.delete(agentWallets).where(eq(agentWallets.agentId, KMS_AGENT_ID));
  await db.update(agents).set({ walletAddress: kmsAddress }).where(eq(agents.id, KMS_AGENT_ID));
  await db.insert(agentWallets).values({
    id: crypto.randomUUID(),
    agentId: KMS_AGENT_ID,
    chainFamily: "evm",
    address: kmsAddress,
    metadata: {
      custody: "external",
      externalKey: {
        providerId: AWS_KMS_EXTERNAL_CUSTODY_PROVIDER_ID,
        keyId: KMS_KEY_ARN,
        region: KMS_REGION,
        exportablePrivateKey: false,
        signingAvailability: "provider-signing",
      },
    },
  });
  await db.insert(policies).values({
    id: `pol-kms-${TENANT_ID}`,
    agentId: KMS_AGENT_ID,
    type: "typed-data",
    enabled: true,
    config: {
      verifyingContractAllowlist: [VERIFYING_CONTRACT],
      allowedChainIds: [8453],
      allowedDomainNames: ["InstitutionalVault"],
      allowedPrimaryTypes: ["Order"],
    },
  });
});

afterAll(async () => {
  const db = getDb();
  await db.delete(vaultSigningFreezes).where(eq(vaultSigningFreezes.tenantId, TENANT_ID));
  await db
    .delete(executionAuthorizationNonces)
    .where(eq(executionAuthorizationNonces.tenantId, TENANT_ID));
  await db.delete(transactions).where(eq(transactions.agentId, LOCAL_AGENT_ID));
  await db.delete(transactions).where(eq(transactions.agentId, KMS_AGENT_ID));
  await db.delete(policies).where(eq(policies.agentId, LOCAL_AGENT_ID));
  await db.delete(policies).where(eq(policies.agentId, KMS_AGENT_ID));
  await db.delete(agentWallets).where(eq(agentWallets.agentId, KMS_AGENT_ID));
  await db.delete(agents).where(eq(agents.tenantId, TENANT_ID));
  await db.delete(userTenants).where(eq(userTenants.tenantId, TENANT_ID));
  await cleanupAgentBehaviorTestDatabase(TENANT_ID);
  if (USING_REAL_POSTGRES) {
    await db.delete(users).where(eq(users.id, USER_ID));
  }
});

describe("Governed EIP-712 typed-data signing across local and external AWS KMS v2 custody", () => {
  test("POST /vault/:agentId/sign-typed-data signs via AWS KMS v2 through GovernedVault and recovers KMS address", async () => {
    await withVaultOverrideForTests(kmsVault, async () => {
      const res = await app.request(`/vault/${KMS_AGENT_ID}/sign-typed-data`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${adminToken}`,
          "X-Steward-Tenant": TENANT_ID,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(TYPED_DATA_PAYLOAD),
      });

      expect(res.status).toBe(200);
      const json = (await res.json()) as { ok: boolean; data: { signature: Hex } };
      expect(json.ok).toBe(true);
      const digest = hashTypedData({
        domain: {
          ...TYPED_DATA_PAYLOAD.domain,
          verifyingContract: VERIFYING_CONTRACT,
        },
        types: TYPED_DATA_PAYLOAD.types,
        primaryType: TYPED_DATA_PAYLOAD.primaryType,
        message: TYPED_DATA_PAYLOAD.value,
      });
      expect(
        getAddress(await recoverAddress({ hash: digest, signature: json.data.signature })),
      ).toBe(kmsAddress);
    });
  });

  test("raw vault.signTypedData fails closed on an external-custody wallet without governed backend binding", async () => {
    await expect(
      kmsVault.signTypedData({
        tenantId: TENANT_ID,
        agentId: KMS_AGENT_ID,
        ...TYPED_DATA_PAYLOAD,
      }),
    ).rejects.toBeInstanceOf(BackendBindingMismatchError);

    await expect(
      vault.signTypedData({
        tenantId: TENANT_ID,
        agentId: KMS_AGENT_ID,
        ...TYPED_DATA_PAYLOAD,
      }),
    ).rejects.toThrow("not supported for external keys");
  });

  test("GovernedVault.signTypedDataAuthorized consumes single-use authorization and blocks replay", async () => {
    const req = {
      tenantId: TENANT_ID,
      agentId: LOCAL_AGENT_ID,
      ...TYPED_DATA_PAYLOAD,
    };
    const digest = executionPayloadDigestForTypedData(req);
    const auth = await mintExecutionAuthorization({
      requestId: crypto.randomUUID(),
      tenantId: TENANT_ID,
      agentId: LOCAL_AGENT_ID,
      capability: "wallet.sign_typed_data",
      payloadDigest: digest,
      backend: "local-vault",
    });
    const governedVault = new GovernedVault(vault, async (authorization, expected) => {
      await consumeExecutionAuthorization(authorization, expected);
    });

    const sig = await governedVault.signTypedDataAuthorized(req, {
      executionAuthorization: auth,
      executionPayloadDigest: digest,
    });
    expect(sig).toMatch(/^0x[0-9a-f]{130}$/i);

    // Replay of the exact same single-use execution authorization must fail closed
    await expect(
      governedVault.signTypedDataAuthorized(req, {
        executionAuthorization: auth,
        executionPayloadDigest: digest,
      }),
    ).rejects.toBeInstanceOf(GovernedVaultError);
  });

  test("active tenant signing freeze blocks external KMS v2 sign-typed-data", async () => {
    const db = getDb();
    const freezeId = crypto.randomUUID();
    await db.insert(vaultSigningFreezes).values({
      id: freezeId,
      tenantId: TENANT_ID,
      scopeType: "tenant",
      reason: "emergency-kill-switch-test",
    });
    try {
      await withVaultOverrideForTests(kmsVault, async () => {
        const res = await app.request(`/vault/${KMS_AGENT_ID}/sign-typed-data`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${adminToken}`,
            "X-Steward-Tenant": TENANT_ID,
            "Content-Type": "application/json",
          },
          body: JSON.stringify(TYPED_DATA_PAYLOAD),
        });
        expect(res.status).toBe(423);
      });
    } finally {
      await db.delete(vaultSigningFreezes).where(eq(vaultSigningFreezes.id, freezeId));
    }
  });
});
