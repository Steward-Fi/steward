import { getAddress, type Hex, hashMessage, hashTypedData, recoverAddress } from "viem";
import {
  assertExternalKeyCustodyProvider,
  assertExternalKeyCustodyProviderV1,
  assertNoExternalPrivateKeyMaterial,
  type ExternalKeyCustodyCapabilities,
  type ExternalKeyCustodyProvider,
  type ExternalKeyHandleImportRequest,
  normalizeExternalKeyHandleRegistration,
} from "./external-key-custody";

export interface ExternalKeyCustodyV1ConformanceSubject {
  /** Return a fresh provider so the negative private-material probe is isolated. */
  createProvider(): ExternalKeyCustodyProvider;
  /** A real/public test handle that the provider can resolve without secret material. */
  validRegistrationRequest: ExternalKeyHandleImportRequest;
}

export interface ExternalKeyCustodyV1ConformanceResult {
  contractVersion: 1;
  providerId: string;
  signingAvailability: "not-supported" | "provider-signing";
}

/**
 * Reusable v1 provider conformance probe for operator-supplied custody adapters.
 *
 * This is intentionally framework-neutral: call it from Bun/Jest/Vitest and
 * expect it to resolve. It verifies the stable identity binding, no-export
 * invariant, registration normalization, provider-signing declaration, and
 * direct-provider rejection of nested private material.
 */
export async function runExternalKeyCustodyV1Conformance(
  subject: ExternalKeyCustodyV1ConformanceSubject,
): Promise<ExternalKeyCustodyV1ConformanceResult> {
  assertNoExternalPrivateKeyMaterial(subject.validRegistrationRequest);
  const provider = subject.createProvider();
  assertExternalKeyCustodyProviderV1(provider);

  const raw = await provider.registerKeyHandle(subject.validRegistrationRequest);
  if (
    raw.tenantId !== subject.validRegistrationRequest.tenantId ||
    raw.agentId !== subject.validRegistrationRequest.agentId ||
    raw.chainFamily !== subject.validRegistrationRequest.chainFamily ||
    raw.address.toLowerCase() !== subject.validRegistrationRequest.address.toLowerCase() ||
    raw.handle.providerId !== subject.validRegistrationRequest.handle.providerId ||
    raw.handle.keyId !== subject.validRegistrationRequest.handle.keyId
  ) {
    throw new Error("External custody v1 provider did not preserve the requested identity binding");
  }
  const registration = normalizeExternalKeyHandleRegistration(
    subject.validRegistrationRequest,
    raw,
  );
  if (registration.exportablePrivateKey !== false) {
    throw new Error("External custody v1 providers must never export private keys");
  }
  if (
    registration.signingAvailability === "provider-signing" &&
    typeof provider.signTransaction !== "function" &&
    !(
      provider.contractVersion === 2 &&
      (typeof provider.signTypedData === "function" || typeof provider.signMessage === "function")
    )
  ) {
    throw new Error("External custody provider declares signing without any signing method");
  }
  const negativeProvider = subject.createProvider();
  const contaminated: ExternalKeyHandleImportRequest = {
    ...subject.validRegistrationRequest,
    metadata: {
      ...(subject.validRegistrationRequest.metadata ?? {}),
      nested: { privateKey: "conformance-probe-must-never-reach-provider" },
    },
  };
  let rejected = false;
  try {
    await negativeProvider.registerKeyHandle(contaminated);
  } catch {
    rejected = true;
  }
  if (!rejected) {
    throw new Error("External custody v1 provider accepted nested private key material");
  }

  return {
    contractVersion: 1,
    providerId: provider.id,
    signingAvailability: registration.signingAvailability,
  };
}

export interface ExternalKeyCustodyV2ConformanceResult {
  contractVersion: 2;
  providerId: string;
  capabilities: ExternalKeyCustodyCapabilities;
  typedDataVerified: boolean;
  messageVerified: boolean;
}

/**
 * Reusable v2 provider conformance probe verifying EIP-712 typed-data signing,
 * EIP-191 message signing, address recovery, and fail-closed rejection of
 * nested private key material across v2 methods.
 */
export async function runExternalKeyCustodyV2Conformance(
  subject: ExternalKeyCustodyV1ConformanceSubject,
): Promise<ExternalKeyCustodyV2ConformanceResult> {
  await runExternalKeyCustodyV1Conformance(subject);
  const provider = subject.createProvider();
  assertExternalKeyCustodyProvider(provider);
  if (provider.contractVersion !== 2) {
    throw new Error(
      `Expected v2 external custody provider, received ${String(provider.contractVersion)}`,
    );
  }
  const capabilities = provider.capabilities ?? {
    eip1559: false,
    typedData: typeof provider.signTypedData === "function",
    signMessage: typeof provider.signMessage === "function",
  };
  const expectedAddress = getAddress(subject.validRegistrationRequest.address);
  let typedDataVerified = false;
  let messageVerified = false;

  if (capabilities.typedData) {
    if (typeof provider.signTypedData !== "function") {
      throw new Error("v2 provider advertises capabilities.typedData without signTypedData()");
    }
    const domain = {
      name: "StewardConformance",
      version: "1",
      chainId: 8453,
      verifyingContract: "0x0000000000000000000000000000000000000001",
    };
    const types = {
      Approval: [
        { name: "owner", type: "address" },
        { name: "nonce", type: "uint256" },
      ],
    };
    const value = { owner: expectedAddress, nonce: "1" };
    const signed = await provider.signTypedData({
      tenantId: subject.validRegistrationRequest.tenantId,
      agentId: subject.validRegistrationRequest.agentId,
      chainFamily: "evm",
      address: expectedAddress,
      handle: subject.validRegistrationRequest.handle,
      domain,
      types,
      primaryType: "Approval",
      value,
    });
    const expectedDigest = hashTypedData({
      domain: {
        ...domain,
        verifyingContract: domain.verifyingContract as `0x${string}`,
      },
      types,
      primaryType: "Approval",
      message: value,
    });
    if (signed.digest.toLowerCase() !== expectedDigest.toLowerCase()) {
      throw new Error("v2 provider returned a mismatched EIP-712 digest");
    }
    if (signed.signature.length === 132) {
      const recovered = getAddress(
        await recoverAddress({ hash: expectedDigest, signature: signed.signature as Hex }),
      );
      if (recovered !== expectedAddress) {
        throw new Error("v2 provider EIP-712 signature failed address recovery");
      }
    }
    typedDataVerified = true;

    let rejected = false;
    try {
      await provider.signTypedData({
        tenantId: subject.validRegistrationRequest.tenantId,
        agentId: subject.validRegistrationRequest.agentId,
        chainFamily: "evm",
        address: expectedAddress,
        handle: subject.validRegistrationRequest.handle,
        domain,
        types,
        primaryType: "Approval",
        value: { ...value, privateKey: "must-reject" },
      });
    } catch {
      rejected = true;
    }
    if (!rejected) {
      throw new Error("v2 provider signTypedData accepted privateKey material");
    }
  }

  if (capabilities.signMessage) {
    if (typeof provider.signMessage !== "function") {
      throw new Error("v2 provider advertises capabilities.signMessage without signMessage()");
    }
    const message = "Steward v2 external custody conformance probe";
    const signed = await provider.signMessage({
      tenantId: subject.validRegistrationRequest.tenantId,
      agentId: subject.validRegistrationRequest.agentId,
      chainFamily: "evm",
      address: expectedAddress,
      handle: subject.validRegistrationRequest.handle,
      message,
    });
    if (signed.signature.length === 132) {
      const recovered = getAddress(
        await recoverAddress({
          hash: hashMessage(message),
          signature: signed.signature as Hex,
        }),
      );
      if (recovered !== expectedAddress) {
        throw new Error("v2 provider EIP-191 signature failed address recovery");
      }
    }
    messageVerified = true;
  }

  return {
    contractVersion: 2,
    providerId: provider.id,
    capabilities,
    typedDataVerified,
    messageVerified,
  };
}
