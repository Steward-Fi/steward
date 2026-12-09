import { secp256k1 } from "@noble/curves/secp256k1";
import { type Address, getAddress, type Hex, hashMessage, hashTypedData, isAddress } from "viem";
import { publicKeyToAddress } from "viem/accounts";
import type {
  ExternalKeyCustodyCapabilities,
  ExternalKeyCustodyProvider,
  ExternalKeyHandleImportRequest,
  ExternalKeyHandleRegistration,
  ExternalKeySignMessageRequest,
  ExternalKeySignMessageResult,
  ExternalKeySignTypedDataRequest,
  ExternalKeySignTypedDataResult,
} from "./external-key-custody";
import {
  assertNoExternalPrivateKeyMaterial,
  EXTERNAL_KEY_CUSTODY_CONTRACT_VERSION_V2,
} from "./external-key-custody";
import { assertNoRawKeyExport, type SignerBackend, type ThresholdKeyRef } from "./signer-backend";

export const THRESHOLD_EXTERNAL_CUSTODY_PROVIDER_ID = "threshold-mpc" as const;

export interface ThresholdExternalKeyCustodyOptions {
  backend: SignerBackend;
  /** Resolve a pinned `ThresholdKeyRef` from the handle's `keyId` (groupId). */
  resolveKeyRef: (keyId: string) => Promise<ThresholdKeyRef | null> | ThresholdKeyRef | null;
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

function evmAddressFromSecp256k1GroupKey(publicKeyHex: string): Address {
  const clean = publicKeyHex.startsWith("0x") ? publicKeyHex.slice(2) : publicKeyHex;
  const uncompressed = secp256k1.ProjectivePoint.fromHex(clean).toRawBytes(false);
  return getAddress(publicKeyToAddress(bytesToHex(uncompressed)));
}

/**
 * Bridges a non-exportable threshold / MPC {@link SignerBackend} (e.g.
 * `@stwd/signer-frost` or CGGMP21 ECDSA) into the unified
 * {@link ExternalKeyCustodyProvider} v2 contract for EIP-712 typed-data and
 * EIP-191 message signing.
 *
 * Enforces {@link assertNoRawKeyExport} at construction and on every signing
 * call, and verifies every threshold signature against the pinned group public
 * key before returning it.
 */
export class ThresholdExternalKeyCustodyProvider implements ExternalKeyCustodyProvider {
  readonly id: string;
  readonly contractVersion = EXTERNAL_KEY_CUSTODY_CONTRACT_VERSION_V2;
  readonly capabilities: ExternalKeyCustodyCapabilities = {
    eip1559: false,
    typedData: true,
    signMessage: true,
    rawDigest: false,
  };

  private readonly backend: SignerBackend;
  private readonly resolveKeyRef: ThresholdExternalKeyCustodyOptions["resolveKeyRef"];

  constructor(options: ThresholdExternalKeyCustodyOptions) {
    assertNoRawKeyExport(options.backend);
    this.backend = options.backend;
    this.resolveKeyRef = options.resolveKeyRef;
    this.id = `external-custody:${THRESHOLD_EXTERNAL_CUSTODY_PROVIDER_ID}:${options.backend.id}`;
  }

  async registerKeyHandle(
    request: ExternalKeyHandleImportRequest,
  ): Promise<ExternalKeyHandleRegistration> {
    assertNoExternalPrivateKeyMaterial(request);
    assertNoRawKeyExport(this.backend);
    if (request.chainFamily !== "evm") {
      throw new Error("Threshold external custody adapter supports EVM handles only");
    }
    if (
      request.handle.providerId !== THRESHOLD_EXTERNAL_CUSTODY_PROVIDER_ID ||
      !request.handle.keyId.trim()
    ) {
      throw new Error(
        `Threshold external custody handle requires providerId=${THRESHOLD_EXTERNAL_CUSTODY_PROVIDER_ID} and keyId`,
      );
    }
    if (!isAddress(request.address)) {
      throw new Error("Threshold external custody registration requires a valid EVM address");
    }
    const keyRef = await this.requirePinnedKeyRef(
      request.handle.keyId,
      getAddress(request.address),
    );
    return {
      custody: "external",
      tenantId: request.tenantId,
      agentId: request.agentId,
      chainFamily: "evm",
      address: getAddress(request.address),
      handle: {
        providerId: THRESHOLD_EXTERNAL_CUSTODY_PROVIDER_ID,
        keyId: keyRef.groupId,
        version: request.handle.version,
        region: request.handle.region,
      },
      venue: request.venue ?? null,
      purpose: request.purpose ?? null,
      metadata: {
        ...(request.metadata ?? {}),
        thresholdScheme: keyRef.scheme,
        threshold: keyRef.threshold,
        participants: keyRef.participants,
      },
      registeredAt: new Date(),
      exportablePrivateKey: false,
      signingAvailability: "provider-signing",
    };
  }

  async exportKeyHandle(): Promise<never> {
    throw new Error("Threshold external custody key handles are never exportable");
  }

  async signTypedData(
    request: ExternalKeySignTypedDataRequest,
  ): Promise<ExternalKeySignTypedDataResult> {
    assertNoExternalPrivateKeyMaterial(request);
    assertNoRawKeyExport(this.backend);
    if (request.chainFamily !== "evm") {
      throw new Error("Threshold external custody EIP-712 signing supports EVM wallets only");
    }
    if (request.handle.providerId !== THRESHOLD_EXTERNAL_CUSTODY_PROVIDER_ID) {
      throw new Error(
        `Threshold external custody handle providerId must be ${THRESHOLD_EXTERNAL_CUSTODY_PROVIDER_ID}`,
      );
    }
    if (!isAddress(request.address)) {
      throw new Error("Threshold external custody requires a valid EVM address");
    }
    const expectedAddress = getAddress(request.address);
    const keyRef = await this.requirePinnedKeyRef(request.handle.keyId, expectedAddress);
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
    const signatureHex = await this.signAndVerifyDigest(keyRef, digest, {
      tenantId: request.tenantId,
      agentId: request.agentId,
      chainFamily: "evm",
      venue: request.venue ?? null,
    });
    return {
      signature: signatureHex,
      digest,
      signerAddress: expectedAddress,
    };
  }

  async signMessage(request: ExternalKeySignMessageRequest): Promise<ExternalKeySignMessageResult> {
    assertNoExternalPrivateKeyMaterial(request);
    assertNoRawKeyExport(this.backend);
    if (request.chainFamily !== "evm") {
      throw new Error("Threshold external custody message signing supports EVM wallets only");
    }
    if (request.handle.providerId !== THRESHOLD_EXTERNAL_CUSTODY_PROVIDER_ID) {
      throw new Error(
        `Threshold external custody handle providerId must be ${THRESHOLD_EXTERNAL_CUSTODY_PROVIDER_ID}`,
      );
    }
    if (!isAddress(request.address)) {
      throw new Error("Threshold external custody requires a valid EVM address");
    }
    const expectedAddress = getAddress(request.address);
    const keyRef = await this.requirePinnedKeyRef(request.handle.keyId, expectedAddress);
    const digest = hashMessage(request.message);
    const signatureHex = await this.signAndVerifyDigest(keyRef, digest, {
      tenantId: request.tenantId,
      agentId: request.agentId,
      chainFamily: "evm",
      venue: request.venue ?? null,
    });
    return {
      signature: signatureHex,
      signerAddress: expectedAddress,
    };
  }

  private async requirePinnedKeyRef(
    keyId: string,
    expectedAddress: Address,
  ): Promise<ThresholdKeyRef> {
    const keyRef = await this.resolveKeyRef(keyId);
    if (!keyRef) {
      throw new Error(
        `Threshold group '${keyId}' is not registered with backend '${this.backend.id}'`,
      );
    }
    if (keyRef.groupId !== keyId) {
      throw new Error("Threshold backend resolved a mismatched groupId");
    }
    if (keyRef.scheme === "frost-secp256k1" || keyRef.scheme === "cggmp21-ecdsa") {
      const derived = evmAddressFromSecp256k1GroupKey(keyRef.publicKey);
      if (derived !== expectedAddress) {
        throw new Error(
          "Threshold group public key does not match the registered external wallet address",
        );
      }
    } else {
      throw new Error(`Unsupported threshold scheme '${keyRef.scheme}' for EVM external custody`);
    }
    return keyRef;
  }

  private async signAndVerifyDigest(
    keyRef: ThresholdKeyRef,
    digest: Hex,
    context: {
      tenantId: string;
      agentId: string;
      chainFamily: "evm";
      venue: string | null;
    },
  ): Promise<Hex> {
    const digestBytes = hexToBytes(digest);
    const signed = await this.backend.sign(keyRef, digestBytes, context);
    const verified = await this.backend.verify(keyRef, digestBytes, signed.signature);
    if (!verified) {
      throw new Error("Threshold signature failed group public-key verification");
    }
    if (keyRef.scheme === "cggmp21-ecdsa" && signed.recid !== undefined) {
      const vByte = signed.recid === 0 || signed.recid === 27 ? "1b" : "1c";
      return `${bytesToHex(signed.signature)}${vByte}` as Hex;
    }
    return bytesToHex(signed.signature);
  }
}
