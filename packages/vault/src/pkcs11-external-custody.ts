import { isIP } from "node:net";
import { secp256k1 } from "@noble/curves/secp256k1";
import {
  type Address,
  createPublicClient,
  getAddress,
  type Hex,
  hashMessage,
  hashTypedData,
  http,
  isAddress,
  isHex,
  keccak256,
  recoverAddress,
  serializeTransaction,
  type TransactionSerializableEIP1559,
  type TransactionSerializableLegacy,
} from "viem";
import { publicKeyToAddress } from "viem/accounts";
import {
  type AwsKmsPreparedTransaction,
  decodeAwsKmsEcdsaSignature,
} from "./aws-kms-external-custody";
import type {
  ExternalKeyCustodyCapabilities,
  ExternalKeyCustodyProvider,
  ExternalKeyHandleImportRequest,
  ExternalKeyHandleRegistration,
  ExternalKeySignMessageRequest,
  ExternalKeySignMessageResult,
  ExternalKeySignTransactionRequest,
  ExternalKeySignTransactionResult,
  ExternalKeySignTypedDataRequest,
  ExternalKeySignTypedDataResult,
} from "./external-key-custody";
import {
  assertNoExternalPrivateKeyMaterial,
  EXTERNAL_KEY_CUSTODY_CONTRACT_VERSION_V2,
  ExternalBroadcastOutcomeUnknownError,
} from "./external-key-custody";

export const PKCS11_EXTERNAL_CUSTODY_PROVIDER_ID = "pkcs11-hsm" as const;
const DEFAULT_PKCS11_TIMEOUT_MS = 10_000;
const SECP256K1_ORDER = BigInt(
  "0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
);
const SECP256K1_HALF_ORDER = SECP256K1_ORDER / 2n;
const SECP256K1_SPKI_PREFIX = Uint8Array.from([
  0x30, 0x56, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
  0x81, 0x04, 0x00, 0x0a, 0x03, 0x42, 0x00,
]);

/**
 * Minimal PKCS#11 asymmetric signing adapter for self-hosted HSMs (CloudHSM,
 * SoftHSM2, YubiHSM, Thales Luna, Utimaco). Keys never leave the HSM token;
 * only public-key export and CKM_ECDSA digest signing are invoked.
 */
export interface Pkcs11SigningSessionLike {
  /**
   * Return the secp256k1 public key for `keyId` as either:
   * - 88-byte DER SubjectPublicKeyInfo (SPKI),
   * - 65-byte uncompressed SEC1 point (`0x04 || x || y`), or
   * - 33-byte compressed SEC1 point (`0x02`/`0x03 || x`).
   */
  getPublicKey(keyId: string): Promise<{ keyId: string; publicKey: Uint8Array }>;
  /**
   * Sign a 32-byte digest with CKM_ECDSA inside the HSM.
   * Returns either 64-byte raw `r || s` (PKCS#11 native CKM_ECDSA output)
   * or ASN.1 DER encoded ECDSA signature.
   */
  signDigest(keyId: string, digest: Uint8Array): Promise<{ keyId: string; signature: Uint8Array }>;
}

export interface Pkcs11EvmRpc {
  getChainId(): Promise<number>;
  prepareTransaction(
    request: ExternalKeySignTransactionRequest,
    address: Address,
  ): Promise<AwsKmsPreparedTransaction>;
  broadcast(serializedTransaction: Hex): Promise<Hex>;
  hasTransaction?(transactionHash: Hex): Promise<boolean>;
}

export interface Pkcs11ExternalKeyCustodyOptions {
  session: Pkcs11SigningSessionLike;
  /** Optional HSM slot/partition label pinned onto every handle's `region` field. */
  slotLabel?: string;
  rpcFactory?: (rpcUrl: string) => Pkcs11EvmRpc;
  maxGasLimit?: bigint;
  maxGasPriceWei?: bigint;
  maxPriorityFeePerGasWei?: bigint;
  maxTotalFeeWei?: bigint;
  requestTimeoutMs?: number;
}

function bytesToHex(bytes: Uint8Array): Hex {
  return `0x${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

function hexToBytes(value: Hex): Uint8Array {
  const out = new Uint8Array((value.length - 2) / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(value.slice(2 + i * 2, 4 + i * 2), 16);
  }
  return out;
}

function unsignedBigIntToHex(value: bigint): Hex {
  return `0x${value.toString(16).padStart(64, "0")}`;
}

function evmAddressFromPublicKeyBytes(publicKey: Uint8Array): Address {
  let sec1Bytes: Uint8Array;
  if (
    publicKey.length === SECP256K1_SPKI_PREFIX.length + 65 &&
    SECP256K1_SPKI_PREFIX.every((byte, idx) => publicKey[idx] === byte)
  ) {
    sec1Bytes = publicKey.slice(SECP256K1_SPKI_PREFIX.length);
  } else if (publicKey.length === 65 || publicKey.length === 33) {
    sec1Bytes = publicKey;
  } else {
    throw new Error("PKCS#11 HSM returned an unsupported secp256k1 public key encoding");
  }
  let uncompressed: Uint8Array;
  try {
    uncompressed = secp256k1.ProjectivePoint.fromHex(sec1Bytes).toRawBytes(false);
  } catch {
    throw new Error("PKCS#11 HSM returned a public key point outside secp256k1");
  }
  return getAddress(publicKeyToAddress(bytesToHex(uncompressed)));
}

/** Decode either PKCS#11 native 64-byte `r || s` or ASN.1 DER ECDSA signature. */
export function decodePkcs11EcdsaSignature(signature: Uint8Array): { r: bigint; s: bigint } {
  if (signature.length === 64) {
    const r = BigInt(bytesToHex(signature.slice(0, 32)));
    const s = BigInt(bytesToHex(signature.slice(32, 64)));
    if (r <= 0n || r >= SECP256K1_ORDER || s <= 0n || s >= SECP256K1_ORDER) {
      throw new Error("PKCS#11 HSM returned raw ECDSA scalars outside secp256k1 order");
    }
    return { r, s };
  }
  return decodeAwsKmsEcdsaSignature(signature);
}

function isPrivateHttpHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "localhost" || host === "::1" || host.endsWith(".localhost")) return true;
  const ipVersion = isIP(host);
  if (ipVersion === 4) {
    const parts = host.split(".").map(Number);
    return (
      parts[0] === 10 ||
      parts[0] === 127 ||
      (parts[0] === 169 && parts[1] === 254) ||
      (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
      (parts[0] === 192 && parts[1] === 168)
    );
  }
  if (ipVersion === 6) {
    return (
      host === "::1" || host.startsWith("fc") || host.startsWith("fd") || host.startsWith("fe80")
    );
  }
  return false;
}

function validateRpcUrl(rawUrl: string): void {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("PKCS#11 external custody EVM RPC must be a valid HTTP(S) URL");
  }
  if (parsed.username || parsed.password) {
    throw new Error("PKCS#11 external custody EVM RPC must not embed URL credentials");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("PKCS#11 external custody EVM RPC must use HTTP(S)");
  }
  if (parsed.protocol === "http:" && !isPrivateHttpHost(parsed.hostname)) {
    throw new Error("PKCS#11 external custody EVM RPC must use HTTPS for a non-private host");
  }
}

function defaultPkcs11RpcFactory(rpcUrl: string, timeoutMs: number): Pkcs11EvmRpc {
  const client = createPublicClient({
    transport: http(rpcUrl, { retryCount: 0, timeout: timeoutMs }),
  });
  return {
    getChainId: () => client.getChainId(),
    async prepareTransaction(request, address) {
      const to = getAddress(request.to);
      const value = BigInt(request.value);
      const data = (request.data ?? "0x") as Hex;
      const nonce =
        request.nonce ?? (await client.getTransactionCount({ address, blockTag: "pending" }));
      const gas = request.gasLimit
        ? BigInt(request.gasLimit)
        : await client.estimateGas({ account: address, to, value, data });

      if (request.txType !== "legacy") {
        if (request.maxFeePerGas !== undefined) {
          return {
            type: "eip1559",
            chainId: request.chainId,
            to,
            value,
            data,
            nonce,
            gas,
            maxFeePerGas: BigInt(request.maxFeePerGas),
            maxPriorityFeePerGas:
              request.maxPriorityFeePerGas !== undefined
                ? BigInt(request.maxPriorityFeePerGas)
                : 0n,
          } satisfies TransactionSerializableEIP1559;
        }
        try {
          const fees = await client.estimateFeesPerGas();
          if (fees.maxFeePerGas !== undefined && fees.maxPriorityFeePerGas !== undefined) {
            return {
              type: "eip1559",
              chainId: request.chainId,
              to,
              value,
              data,
              nonce,
              gas,
              maxFeePerGas: fees.maxFeePerGas,
              maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
            } satisfies TransactionSerializableEIP1559;
          }
        } catch {
          if (request.txType === "eip1559") {
            throw new Error("PKCS#11 EVM RPC does not support EIP-1559 fee estimation");
          }
        }
      }
      const gasPrice = await client.getGasPrice();
      return {
        type: "legacy",
        chainId: request.chainId,
        to,
        value,
        data,
        nonce,
        gas,
        gasPrice,
      } satisfies TransactionSerializableLegacy;
    },
    broadcast: (serializedTransaction) => client.sendRawTransaction({ serializedTransaction }),
    async hasTransaction(transactionHash) {
      try {
        const tx = await client.getTransaction({ hash: transactionHash });
        return tx.hash.toLowerCase() === transactionHash.toLowerCase();
      } catch {
        return false;
      }
    },
  };
}

export class Pkcs11ExternalKeyCustodyProvider implements ExternalKeyCustodyProvider {
  readonly id = "external-custody:pkcs11-hsm";
  readonly contractVersion = EXTERNAL_KEY_CUSTODY_CONTRACT_VERSION_V2;
  readonly capabilities: ExternalKeyCustodyCapabilities = {
    eip1559: true,
    typedData: true,
    signMessage: true,
    rawDigest: false,
  };

  private readonly session: Pkcs11SigningSessionLike;
  private readonly slotLabel?: string;
  private readonly rpcFactory: (rpcUrl: string) => Pkcs11EvmRpc;
  private readonly maxGasLimit?: bigint;
  private readonly maxGasPriceWei?: bigint;
  private readonly maxPriorityFeePerGasWei?: bigint;
  private readonly maxTotalFeeWei?: bigint;
  private readonly requestTimeoutMs: number;

  constructor(options: Pkcs11ExternalKeyCustodyOptions) {
    if (!options.session) {
      throw new Error("PKCS#11 external custody requires an explicit signing session");
    }
    this.session = options.session;
    this.slotLabel = options.slotLabel?.trim() || undefined;
    this.requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_PKCS11_TIMEOUT_MS;
    if (!Number.isSafeInteger(this.requestTimeoutMs) || this.requestTimeoutMs <= 0) {
      throw new Error("PKCS#11 external custody requestTimeoutMs must be a positive safe integer");
    }
    this.rpcFactory =
      options.rpcFactory ?? ((rpcUrl) => defaultPkcs11RpcFactory(rpcUrl, this.requestTimeoutMs));
    this.maxGasLimit = options.maxGasLimit;
    this.maxGasPriceWei = options.maxGasPriceWei;
    this.maxPriorityFeePerGasWei = options.maxPriorityFeePerGasWei;
    this.maxTotalFeeWei = options.maxTotalFeeWei;
  }

  async registerKeyHandle(
    request: ExternalKeyHandleImportRequest,
  ): Promise<ExternalKeyHandleRegistration> {
    assertNoExternalPrivateKeyMaterial(request);
    if (request.chainFamily !== "evm") {
      throw new Error("PKCS#11 external custody supports EVM key handles only");
    }
    if (
      request.handle.providerId !== PKCS11_EXTERNAL_CUSTODY_PROVIDER_ID ||
      !request.handle.keyId.trim()
    ) {
      throw new Error(
        `PKCS#11 external custody handle requires providerId=${PKCS11_EXTERNAL_CUSTODY_PROVIDER_ID} and keyId`,
      );
    }
    this.assertSlotLabel(request.handle.region);
    if (!isAddress(request.address)) {
      throw new Error("PKCS#11 external custody registration requires a valid EVM address");
    }
    const resolved = await this.resolveIdentity(request.handle.keyId);
    if (resolved.keyId !== request.handle.keyId) {
      throw new Error("PKCS#11 HSM returned a non-matching canonical keyId");
    }
    if (resolved.address !== getAddress(request.address)) {
      throw new Error(
        "PKCS#11 HSM public key does not match the requested external wallet address",
      );
    }
    return {
      custody: "external",
      tenantId: request.tenantId,
      agentId: request.agentId,
      chainFamily: "evm",
      address: resolved.address,
      handle: {
        providerId: PKCS11_EXTERNAL_CUSTODY_PROVIDER_ID,
        keyId: request.handle.keyId,
        version: request.handle.version,
        region: this.slotLabel ?? request.handle.region,
      },
      venue: request.venue ?? null,
      purpose: request.purpose ?? null,
      metadata: request.metadata ?? {},
      registeredAt: new Date(),
      exportablePrivateKey: false,
      signingAvailability: "provider-signing",
    };
  }

  async exportKeyHandle(): Promise<never> {
    throw new Error("PKCS#11 external custody key handles are not exportable through Steward");
  }

  async signTransaction(
    request: ExternalKeySignTransactionRequest,
  ): Promise<ExternalKeySignTransactionResult> {
    assertNoExternalPrivateKeyMaterial(request);
    if (request.chainFamily !== "evm") {
      throw new Error("PKCS#11 external custody supports EVM transaction signing only");
    }
    if (
      request.handle.providerId !== PKCS11_EXTERNAL_CUSTODY_PROVIDER_ID ||
      !request.handle.keyId.trim()
    ) {
      throw new Error(
        `PKCS#11 external custody handle providerId must be ${PKCS11_EXTERNAL_CUSTODY_PROVIDER_ID}`,
      );
    }
    this.assertSlotLabel(request.handle.region);
    if (!isAddress(request.address) || !isAddress(request.to)) {
      throw new Error("PKCS#11 external custody requires valid EVM addresses");
    }
    if (!Number.isSafeInteger(request.chainId) || request.chainId <= 0) {
      throw new Error("PKCS#11 external custody requires a positive EVM chainId");
    }
    if (BigInt(request.value) < 0n) {
      throw new Error("PKCS#11 external custody value cannot be negative");
    }
    if (request.data !== undefined && !isHex(request.data)) {
      throw new Error("PKCS#11 external custody data must be hex encoded");
    }
    if (!request.rpcUrl?.trim()) {
      throw new Error("PKCS#11 external custody requires an EVM RPC URL");
    }
    validateRpcUrl(request.rpcUrl);

    const expectedAddress = getAddress(request.address);
    await this.verifyIdentityBinding(request.handle.keyId, expectedAddress);

    const rpc = this.rpcFactory(request.rpcUrl);
    if ((await this.withDeadline(rpc.getChainId(), "RPC chain lookup")) !== request.chainId) {
      throw new Error("PKCS#11 RPC endpoint is connected to the wrong chainId");
    }
    const transaction = await this.withDeadline(
      rpc.prepareTransaction(request, expectedAddress),
      "RPC transaction preparation",
    );
    if (
      transaction.type !== undefined &&
      transaction.type !== "legacy" &&
      transaction.type !== "eip1559"
    ) {
      throw new Error("PKCS#11 external custody supports legacy and EIP-1559 transactions only");
    }
    if (transaction.chainId !== request.chainId) {
      throw new Error("PKCS#11 RPC prepared a transaction for the wrong chainId");
    }
    if (!transaction.to || getAddress(transaction.to) !== getAddress(request.to)) {
      throw new Error("PKCS#11 RPC prepared a transaction for the wrong recipient");
    }
    if ((transaction.value ?? 0n) !== BigInt(request.value)) {
      throw new Error("PKCS#11 RPC prepared a transaction with the wrong value");
    }
    if ((transaction.data ?? "0x").toLowerCase() !== (request.data ?? "0x").toLowerCase()) {
      throw new Error("PKCS#11 RPC prepared a transaction with the wrong calldata");
    }
    if (!this.maxGasLimit || !this.maxGasPriceWei || !this.maxTotalFeeWei) {
      throw new Error("PKCS#11 external custody fee maxima are not configured");
    }
    if (!transaction.gas || transaction.gas <= 0n || transaction.gas > this.maxGasLimit) {
      throw new Error("PKCS#11 RPC prepared a transaction above the configured gas limit maximum");
    }

    if (transaction.type === "eip1559") {
      if (
        !transaction.maxFeePerGas ||
        transaction.maxFeePerGas <= 0n ||
        transaction.maxFeePerGas > this.maxGasPriceWei
      ) {
        throw new Error(
          "PKCS#11 RPC prepared an EIP-1559 transaction above the configured maxFeePerGas maximum",
        );
      }
      if (
        transaction.maxPriorityFeePerGas === undefined ||
        transaction.maxPriorityFeePerGas < 0n ||
        transaction.maxPriorityFeePerGas > transaction.maxFeePerGas
      ) {
        throw new Error("PKCS#11 RPC prepared an EIP-1559 transaction with invalid priority fee");
      }
      if (
        this.maxPriorityFeePerGasWei !== undefined &&
        transaction.maxPriorityFeePerGas > this.maxPriorityFeePerGasWei
      ) {
        throw new Error(
          "PKCS#11 RPC prepared an EIP-1559 transaction above the configured priority fee maximum",
        );
      }
      if (transaction.gas * transaction.maxFeePerGas > this.maxTotalFeeWei) {
        throw new Error(
          "PKCS#11 RPC prepared an EIP-1559 transaction above the configured total fee maximum",
        );
      }
    } else {
      if (
        !transaction.gasPrice ||
        transaction.gasPrice <= 0n ||
        transaction.gasPrice > this.maxGasPriceWei
      ) {
        throw new Error(
          "PKCS#11 RPC prepared a transaction above the configured gas price maximum",
        );
      }
      if (transaction.gas * transaction.gasPrice > this.maxTotalFeeWei) {
        throw new Error(
          "PKCS#11 RPC prepared a transaction above the configured total fee maximum",
        );
      }
    }

    const digest = keccak256(serializeTransaction(transaction));
    const { r, s, yParity } = await this.signDigestForAddress(
      request.handle.keyId,
      digest,
      expectedAddress,
    );
    const serialized =
      transaction.type === "eip1559"
        ? serializeTransaction(transaction, { r, s, yParity })
        : serializeTransaction(transaction, { r, s, v: yParity === 0 ? 27n : 28n });
    const expectedTransactionHash = keccak256(serialized);
    let result: Hex = serialized;

    if (request.broadcast) {
      if (!request.onPreparedBroadcast) {
        throw new Error("PKCS#11 broadcasts require a durable pre-broadcast checkpoint");
      }
      await request.onPreparedBroadcast(expectedTransactionHash);
      try {
        result = await this.withDeadline(rpc.broadcast(serialized), "RPC broadcast");
      } catch (cause) {
        const reconciled = rpc.hasTransaction
          ? await this.withDeadline(
              rpc.hasTransaction(expectedTransactionHash),
              "RPC broadcast reconciliation",
            ).catch(() => false)
          : false;
        if (reconciled) {
          result = expectedTransactionHash;
        } else {
          throw new ExternalBroadcastOutcomeUnknownError(expectedTransactionHash, { cause });
        }
      }
      if (
        typeof result !== "string" ||
        result.toLowerCase() !== expectedTransactionHash.toLowerCase()
      ) {
        throw new ExternalBroadcastOutcomeUnknownError(expectedTransactionHash, {
          cause: new Error("PKCS#11 RPC returned a mismatched transaction hash"),
        });
      }
    }

    return { result, broadcast: request.broadcast };
  }

  async signTypedData(
    request: ExternalKeySignTypedDataRequest,
  ): Promise<ExternalKeySignTypedDataResult> {
    assertNoExternalPrivateKeyMaterial(request);
    if (request.chainFamily !== "evm") {
      throw new Error("PKCS#11 external custody EIP-712 signing supports EVM wallets only");
    }
    if (
      request.handle.providerId !== PKCS11_EXTERNAL_CUSTODY_PROVIDER_ID ||
      !request.handle.keyId.trim()
    ) {
      throw new Error(
        `PKCS#11 external custody handle providerId must be ${PKCS11_EXTERNAL_CUSTODY_PROVIDER_ID}`,
      );
    }
    this.assertSlotLabel(request.handle.region);
    if (!isAddress(request.address)) {
      throw new Error("PKCS#11 external custody requires a valid EVM address");
    }
    const expectedAddress = getAddress(request.address);
    await this.verifyIdentityBinding(request.handle.keyId, expectedAddress);

    const digest = hashTypedData({
      domain: {
        name: request.domain.name,
        version: request.domain.version,
        chainId: request.domain.chainId,
        verifyingContract: request.domain.verifyingContract as Address | undefined,
        salt: request.domain.salt as Hex | undefined,
      },
      types: request.types as Record<string, Array<{ name: string; type: string }>>,
      primaryType: request.primaryType,
      message: request.value,
    });
    const { r, s, yParity } = await this.signDigestForAddress(
      request.handle.keyId,
      digest,
      expectedAddress,
    );
    const vHex = yParity === 0 ? "1b" : "1c";
    return {
      signature: `0x${r.slice(2)}${s.slice(2)}${vHex}`,
      digest,
      signerAddress: expectedAddress,
    };
  }

  async signMessage(request: ExternalKeySignMessageRequest): Promise<ExternalKeySignMessageResult> {
    assertNoExternalPrivateKeyMaterial(request);
    if (request.chainFamily !== "evm") {
      throw new Error("PKCS#11 external custody message signing supports EVM wallets only");
    }
    if (
      request.handle.providerId !== PKCS11_EXTERNAL_CUSTODY_PROVIDER_ID ||
      !request.handle.keyId.trim()
    ) {
      throw new Error(
        `PKCS#11 external custody handle providerId must be ${PKCS11_EXTERNAL_CUSTODY_PROVIDER_ID}`,
      );
    }
    this.assertSlotLabel(request.handle.region);
    if (!isAddress(request.address)) {
      throw new Error("PKCS#11 external custody requires a valid EVM address");
    }
    const expectedAddress = getAddress(request.address);
    await this.verifyIdentityBinding(request.handle.keyId, expectedAddress);

    const digest = hashMessage(request.message);
    const { r, s, yParity } = await this.signDigestForAddress(
      request.handle.keyId,
      digest,
      expectedAddress,
    );
    const vHex = yParity === 0 ? "1b" : "1c";
    return {
      signature: `0x${r.slice(2)}${s.slice(2)}${vHex}`,
      signerAddress: expectedAddress,
    };
  }

  private assertSlotLabel(handleRegion: string | undefined): void {
    if (this.slotLabel && handleRegion !== this.slotLabel) {
      throw new Error("PKCS#11 external custody handle region must match the configured HSM slot");
    }
  }

  private async resolveIdentity(keyId: string): Promise<{ keyId: string; address: Address }> {
    const response = await this.withDeadline(
      this.session.getPublicKey(keyId),
      "HSM public key lookup",
    );
    return {
      keyId: response.keyId,
      address: evmAddressFromPublicKeyBytes(response.publicKey),
    };
  }

  private async verifyIdentityBinding(keyId: string, expectedAddress: Address): Promise<void> {
    const resolved = await this.resolveIdentity(keyId);
    if (resolved.keyId !== keyId) {
      throw new Error("PKCS#11 external custody handle is not pinned to the canonical HSM keyId");
    }
    if (resolved.address !== expectedAddress) {
      throw new Error(
        "PKCS#11 HSM public key no longer matches the registered external wallet address",
      );
    }
  }

  private async signDigestForAddress(
    keyId: string,
    digest: Hex,
    expectedAddress: Address,
  ): Promise<{ r: Hex; s: Hex; yParity: 0 | 1 }> {
    const response = await this.withDeadline(
      this.session.signDigest(keyId, hexToBytes(digest)),
      "HSM sign",
    );
    if (response.keyId !== keyId) {
      throw new Error("PKCS#11 HSM sign returned a different canonical keyId");
    }
    const decoded = decodePkcs11EcdsaSignature(response.signature);
    const normalizedS = decoded.s > SECP256K1_HALF_ORDER ? SECP256K1_ORDER - decoded.s : decoded.s;
    const r = unsignedBigIntToHex(decoded.r);
    const s = unsignedBigIntToHex(normalizedS);
    let yParity: 0 | 1 | undefined;
    for (const candidate of [0, 1] as const) {
      const recovered = getAddress(
        await recoverAddress({ hash: digest, signature: { r, s, yParity: candidate } }),
      );
      if (recovered === expectedAddress) {
        yParity = candidate;
        break;
      }
    }
    if (yParity === undefined) {
      throw new Error(
        "PKCS#11 HSM signature does not recover to the registered external wallet address",
      );
    }
    return { r, s, yParity };
  }

  private async withDeadline<T>(promise: Promise<T>, operation: string): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<never>((_, reject) => {
      timer = setTimeout(
        () => reject(new Error(`PKCS#11 external custody ${operation} timed out`)),
        this.requestTimeoutMs,
      );
    });
    try {
      return await Promise.race([promise, deadline]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
}
