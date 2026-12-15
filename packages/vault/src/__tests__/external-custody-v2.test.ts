import { describe, expect, test } from "bun:test";
import { secp256k1 } from "@noble/curves/secp256k1";
import {
  type Address,
  getAddress,
  type Hex,
  hashMessage,
  hashTypedData,
  parseTransaction,
  recoverAddress,
  recoverTransactionAddress,
} from "viem";
import { publicKeyToAddress } from "viem/accounts";
import {
  AWS_KMS_EXTERNAL_CUSTODY_PROVIDER_ID,
  type AwsKmsEvmRpc,
  AwsKmsExternalKeyCustodyProvider,
  type AwsKmsPreparedTransaction,
  type AwsKmsSigningClientLike,
} from "../aws-kms-external-custody";
import {
  ExternalBroadcastOutcomeUnknownError,
  type ExternalKeyHandleImportRequest,
} from "../external-key-custody";
import { runExternalKeyCustodyV2Conformance } from "../external-key-custody-conformance";
import {
  PKCS11_EXTERNAL_CUSTODY_PROVIDER_ID,
  Pkcs11ExternalKeyCustodyProvider,
  type Pkcs11SigningSessionLike,
} from "../pkcs11-external-custody";
import type { SignerBackend, ThresholdKeyRef } from "../signer-backend";
import {
  THRESHOLD_EXTERNAL_CUSTODY_PROVIDER_ID,
  ThresholdExternalKeyCustodyProvider,
} from "../threshold-external-custody";

const KMS_REGION = "us-east-1";
const KMS_KEY_ARN = "arn:aws:kms:us-east-1:123456789012:key/22222222-3333-4444-5555-666666666666";
const RECIPIENT = getAddress("0x000000000000000000000000000000000000dead");
const SECP256K1_SPKI_PREFIX = Uint8Array.from([
  0x30, 0x56, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
  0x81, 0x04, 0x00, 0x0a, 0x03, 0x42, 0x00,
]);

function bytesToHex(bytes: Uint8Array): Hex {
  return `0x${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

function addressForPrivateKey(privateKey: Uint8Array): Address {
  const pub = secp256k1.getPublicKey(privateKey, false);
  return getAddress(publicKeyToAddress(bytesToHex(pub)));
}

function spkiForPrivateKey(privateKey: Uint8Array): Uint8Array {
  const pub = secp256k1.getPublicKey(privateKey, false);
  const spki = new Uint8Array(SECP256K1_SPKI_PREFIX.length + pub.length);
  spki.set(SECP256K1_SPKI_PREFIX, 0);
  spki.set(pub, SECP256K1_SPKI_PREFIX.length);
  return spki;
}

class MockAwsKms implements AwsKmsSigningClientLike {
  signCalls = 0;

  constructor(private readonly privateKey: Uint8Array) {}

  async send(command: unknown): Promise<unknown> {
    const cmd = command as { commandName: string; input: { KeyId: string; Message?: Uint8Array } };
    if (cmd.commandName === "GetPublicKeyCommand") {
      return {
        KeyId: KMS_KEY_ARN,
        PublicKey: spkiForPrivateKey(this.privateKey),
        KeySpec: "ECC_SECG_P256K1",
        KeyUsage: "SIGN_VERIFY",
        SigningAlgorithms: ["ECDSA_SHA_256"],
      };
    }
    if (cmd.commandName === "SignCommand") {
      this.signCalls += 1;
      const sig = secp256k1.sign(cmd.input.Message!, this.privateKey, { lowS: false });
      return {
        KeyId: KMS_KEY_ARN,
        Signature: sig.toDERRawBytes(),
        SigningAlgorithm: "ECDSA_SHA_256",
      };
    }
    throw new Error(`Unexpected KMS command: ${cmd.commandName}`);
  }
}

function makeEip1559Rpc(overrides?: {
  prepared?: Partial<AwsKmsPreparedTransaction>;
  failBroadcast?: boolean;
}): AwsKmsEvmRpc {
  return {
    async getChainId() {
      return 8453;
    },
    async prepareTransaction(req) {
      return {
        type: "eip1559",
        chainId: req.chainId,
        to: getAddress(req.to),
        value: BigInt(req.value),
        data: (req.data ?? "0x") as Hex,
        nonce: req.nonce ?? 7,
        gas: req.gasLimit ? BigInt(req.gasLimit) : 65_000n,
        maxFeePerGas: req.maxFeePerGas ? BigInt(req.maxFeePerGas) : 20_000_000_000n,
        maxPriorityFeePerGas: req.maxPriorityFeePerGas
          ? BigInt(req.maxPriorityFeePerGas)
          : 1_500_000_000n,
        ...(overrides?.prepared ?? {}),
      } as AwsKmsPreparedTransaction;
    },
    async broadcast(serialized) {
      if (overrides?.failBroadcast) throw new Error("socket hang up");
      const { keccak256 } = await import("viem");
      return keccak256(serialized);
    },
    async hasTransaction() {
      return false;
    },
  };
}

describe("ExternalKeyCustodyProvider v2", () => {
  test("AWS KMS passes full v2 conformance (EIP-1559 + EIP-712 + EIP-191)", async () => {
    const privateKey = secp256k1.utils.randomPrivateKey();
    const address = addressForPrivateKey(privateKey);
    const kms = new MockAwsKms(privateKey);
    const req: ExternalKeyHandleImportRequest = {
      tenantId: "tenant-v2",
      agentId: "agent-kms-v2",
      chainFamily: "evm",
      address,
      handle: {
        providerId: AWS_KMS_EXTERNAL_CUSTODY_PROVIDER_ID,
        keyId: KMS_KEY_ARN,
        region: KMS_REGION,
      },
    };

    const result = await runExternalKeyCustodyV2Conformance({
      createProvider: () =>
        new AwsKmsExternalKeyCustodyProvider({
          client: kms,
          region: KMS_REGION,
          rpcFactory: () => makeEip1559Rpc(),
          maxGasLimit: 500_000n,
          maxGasPriceWei: 100_000_000_000n,
          maxPriorityFeePerGasWei: 5_000_000_000n,
          maxTotalFeeWei: 50_000_000_000_000_000n,
        }),
      validRegistrationRequest: req,
    });

    expect(result).toEqual({
      contractVersion: 2,
      providerId: "external-custody:aws-kms",
      capabilities: {
        eip1559: true,
        typedData: true,
        signMessage: true,
        rawDigest: false,
      },
      typedDataVerified: true,
      messageVerified: true,
    });
  });

  test("AWS KMS signs and recovers EIP-1559 type-2 transactions and enforces fee caps", async () => {
    const privateKey = secp256k1.utils.randomPrivateKey();
    const address = addressForPrivateKey(privateKey);
    const provider = new AwsKmsExternalKeyCustodyProvider({
      client: new MockAwsKms(privateKey),
      region: KMS_REGION,
      rpcFactory: () => makeEip1559Rpc(),
      maxGasLimit: 500_000n,
      maxGasPriceWei: 50_000_000_000n,
      maxPriorityFeePerGasWei: 2_000_000_000n,
      maxTotalFeeWei: 10_000_000_000_000_000n,
    });

    const signed = await provider.signTransaction({
      tenantId: "tenant-v2",
      agentId: "agent-eip1559",
      chainFamily: "evm",
      address,
      handle: {
        providerId: AWS_KMS_EXTERNAL_CUSTODY_PROVIDER_ID,
        keyId: KMS_KEY_ARN,
        region: KMS_REGION,
      },
      chainId: 8453,
      to: RECIPIENT,
      value: "1000000000000000",
      txType: "eip1559",
      maxFeePerGas: "25000000000",
      maxPriorityFeePerGas: "1500000000",
      broadcast: false,
      rpcUrl: "https://rpc.example.invalid",
    });

    const parsed = parseTransaction(signed.result as Hex);
    expect(parsed.type).toBe("eip1559");
    expect(parsed.chainId).toBe(8453);
    expect(parsed.maxFeePerGas).toBe(25_000_000_000n);
    expect(parsed.maxPriorityFeePerGas).toBe(1_500_000_000n);
    const recovered = await recoverTransactionAddress({
      serializedTransaction: signed.result as `0x02${string}`,
    });
    expect(getAddress(recovered)).toBe(address);

    // Reject priority fee above cap
    await expect(
      provider.signTransaction({
        tenantId: "tenant-v2",
        agentId: "agent-eip1559",
        chainFamily: "evm",
        address,
        handle: {
          providerId: AWS_KMS_EXTERNAL_CUSTODY_PROVIDER_ID,
          keyId: KMS_KEY_ARN,
          region: KMS_REGION,
        },
        chainId: 8453,
        to: RECIPIENT,
        value: "0",
        txType: "eip1559",
        maxFeePerGas: "25000000000",
        maxPriorityFeePerGas: "3000000000",
        broadcast: false,
        rpcUrl: "https://rpc.example.invalid",
      }),
    ).rejects.toThrow("maxPriorityFeePerGas maximum");
  });

  test("AWS KMS signs Safe v1.4.1 SafeTx EIP-712 payload and SIWE EIP-191 message", async () => {
    const privateKey = secp256k1.utils.randomPrivateKey();
    const address = addressForPrivateKey(privateKey);
    const provider = new AwsKmsExternalKeyCustodyProvider({
      client: new MockAwsKms(privateKey),
      region: KMS_REGION,
    });

    const safeDomain = {
      chainId: 8453,
      verifyingContract: getAddress("0x1111111111111111111111111111111111111111"),
    };
    const safeTypes = {
      SafeTx: [
        { name: "to", type: "address" },
        { name: "value", type: "uint256" },
        { name: "data", type: "bytes" },
        { name: "operation", type: "uint8" },
        { name: "safeTxGas", type: "uint256" },
        { name: "baseGas", type: "uint256" },
        { name: "gasPrice", type: "uint256" },
        { name: "gasToken", type: "address" },
        { name: "refundReceiver", type: "address" },
        { name: "nonce", type: "uint256" },
      ],
    };
    const safeMessage = {
      to: RECIPIENT,
      value: "0",
      data: "0x",
      operation: 0,
      safeTxGas: "0",
      baseGas: "0",
      gasPrice: "0",
      gasToken: "0x0000000000000000000000000000000000000000",
      refundReceiver: "0x0000000000000000000000000000000000000000",
      nonce: "4",
    };

    const typed = await provider.signTypedData({
      tenantId: "tenant-v2",
      agentId: "agent-safe-cosigner",
      chainFamily: "evm",
      address,
      handle: {
        providerId: AWS_KMS_EXTERNAL_CUSTODY_PROVIDER_ID,
        keyId: KMS_KEY_ARN,
        region: KMS_REGION,
      },
      domain: safeDomain,
      types: safeTypes,
      primaryType: "SafeTx",
      value: safeMessage,
    });

    const expectedDigest = hashTypedData({
      domain: {
        chainId: safeDomain.chainId,
        verifyingContract: safeDomain.verifyingContract,
      },
      types: safeTypes,
      primaryType: "SafeTx",
      message: safeMessage,
    });
    expect(typed.digest).toBe(expectedDigest);
    expect(
      getAddress(await recoverAddress({ hash: expectedDigest, signature: typed.signature as Hex })),
    ).toBe(address);

    const siwe = "app.example.test wants you to sign in with your Ethereum account";
    const msgSig = await provider.signMessage({
      tenantId: "tenant-v2",
      agentId: "agent-safe-cosigner",
      chainFamily: "evm",
      address,
      handle: {
        providerId: AWS_KMS_EXTERNAL_CUSTODY_PROVIDER_ID,
        keyId: KMS_KEY_ARN,
        region: KMS_REGION,
      },
      message: siwe,
    });
    expect(
      getAddress(
        await recoverAddress({ hash: hashMessage(siwe), signature: msgSig.signature as Hex }),
      ),
    ).toBe(address);
  });

  test("PKCS#11 HSM provider passes v2 conformance, EIP-1559 signing, and ambiguous broadcast guard", async () => {
    const privateKey = secp256k1.utils.randomPrivateKey();
    const address = addressForPrivateKey(privateKey);
    const keyId = "hsm-key-01";
    const session: Pkcs11SigningSessionLike = {
      async getPublicKey(id) {
        return { keyId: id, publicKey: secp256k1.getPublicKey(privateKey, true) };
      },
      async signDigest(id, digest) {
        // Native PKCS#11 CKM_ECDSA returns raw 64-byte r || s
        const sig = secp256k1.sign(digest, privateKey, { lowS: false });
        return { keyId: id, signature: sig.toCompactRawBytes() };
      },
    };

    const req: ExternalKeyHandleImportRequest = {
      tenantId: "tenant-hsm",
      agentId: "agent-hsm",
      chainFamily: "evm",
      address,
      handle: {
        providerId: PKCS11_EXTERNAL_CUSTODY_PROVIDER_ID,
        keyId,
        region: "hsm-slot-0",
      },
    };

    const conformance = await runExternalKeyCustodyV2Conformance({
      createProvider: () =>
        new Pkcs11ExternalKeyCustodyProvider({
          session,
          slotLabel: "hsm-slot-0",
          rpcFactory: () => makeEip1559Rpc(),
          maxGasLimit: 500_000n,
          maxGasPriceWei: 100_000_000_000n,
          maxTotalFeeWei: 50_000_000_000_000_000n,
        }),
      validRegistrationRequest: req,
    });
    expect(conformance.typedDataVerified).toBe(true);
    expect(conformance.messageVerified).toBe(true);

    // Ambiguous broadcast throws ExternalBroadcastOutcomeUnknownError after checkpoint
    const checkpoints: string[] = [];
    const providerFailBroadcast = new Pkcs11ExternalKeyCustodyProvider({
      session,
      slotLabel: "hsm-slot-0",
      rpcFactory: () => makeEip1559Rpc({ failBroadcast: true }),
      maxGasLimit: 500_000n,
      maxGasPriceWei: 100_000_000_000n,
      maxTotalFeeWei: 50_000_000_000_000_000n,
    });
    await expect(
      providerFailBroadcast.signTransaction({
        tenantId: "tenant-hsm",
        agentId: "agent-hsm",
        chainFamily: "evm",
        address,
        handle: req.handle,
        chainId: 8453,
        to: RECIPIENT,
        value: "0",
        broadcast: true,
        rpcUrl: "https://rpc.example.invalid",
        onPreparedBroadcast: async (hash) => {
          checkpoints.push(hash);
        },
      }),
    ).rejects.toBeInstanceOf(ExternalBroadcastOutcomeUnknownError);
    expect(checkpoints).toHaveLength(1);
  });

  test("Threshold/MPC SignerBackend adapter passes v2 conformance and rejects raw-key export claims", async () => {
    const privateKey = secp256k1.utils.randomPrivateKey();
    const compressedPub = secp256k1.getPublicKey(privateKey, true);
    const address = addressForPrivateKey(privateKey);
    const keyRef: ThresholdKeyRef = {
      backend: "cggmp21-ecdsa@2of3",
      groupId: "grp-treasury-1",
      publicKey: bytesToHex(compressedPub),
      scheme: "cggmp21-ecdsa",
      threshold: 2,
      participants: 3,
    };

    const backend: SignerBackend = {
      id: "cggmp21-ecdsa@2of3",
      capabilities: { canReturnRawKey: false, supportsReshare: false },
      async generate() {
        return keyRef;
      },
      async sign(_ref, message) {
        const sig = secp256k1.sign(message, privateKey, { lowS: true });
        return { signature: sig.toCompactRawBytes(), recid: sig.recovery };
      },
      async verify(_ref, message, signature) {
        return secp256k1.verify(signature, message, compressedPub);
      },
    };

    const req: ExternalKeyHandleImportRequest = {
      tenantId: "tenant-mpc",
      agentId: "agent-mpc",
      chainFamily: "evm",
      address,
      handle: {
        providerId: THRESHOLD_EXTERNAL_CUSTODY_PROVIDER_ID,
        keyId: keyRef.groupId,
      },
    };

    const conformance = await runExternalKeyCustodyV2Conformance({
      createProvider: () =>
        new ThresholdExternalKeyCustodyProvider({
          backend,
          resolveKeyRef: (id) => (id === keyRef.groupId ? keyRef : null),
        }),
      validRegistrationRequest: req,
    });
    expect(conformance.typedDataVerified).toBe(true);
    expect(conformance.messageVerified).toBe(true);

    // Must fail closed if a backend lies about canReturnRawKey
    const badBackend = {
      ...backend,
      capabilities: { canReturnRawKey: true as unknown as false, supportsReshare: false },
    };
    expect(
      () =>
        new ThresholdExternalKeyCustodyProvider({
          backend: badBackend,
          resolveKeyRef: () => keyRef,
        }),
    ).toThrow("must never expose raw key export");
  });
});
