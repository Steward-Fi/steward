import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  type Address,
  encodeFunctionData,
  encodePacked,
  getAddress,
  type Hex,
  hexToBigInt,
  keccak256,
  parseAbi,
  size,
  slice,
  toBytes,
} from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import {
  buildSafeTxTypedData,
  collectHybridSafeSignatures,
  computeSafeDomainSeparator,
  computeSafeTxHash,
  createErc1271Verifier,
  decodeSafeTransactionCalldata,
  EIP1271_LEGACY_MAGIC_VALUE,
  EIP1271_MAGIC_VALUE,
  encodeSafeTxHashPreimage,
  isSupportedSafeVersion,
  normalizeSafeTransaction,
  packSafeSignatures,
  SAFE_DOMAIN_SEPARATOR_TYPEHASH,
  SAFE_TX_TYPEHASH,
  SafeOrchestratorError,
  type SafeReadClient,
  safeDomain,
  unpackSafeSignatureOwners,
  type VerifiedSafeSignature,
  verifySafeOnchainGovernance,
  verifySafeSignature,
} from "../safe-orchestrator";

interface Vector {
  chainId: number;
  version: string;
  safe: string;
  to: string;
  value: string;
  data: string | null;
  operation: number;
  safeTxGas: string;
  baseGas: string;
  gasPrice: string;
  gasToken: string;
  refundReceiver: string;
  nonce: string;
  safeTxHash: string;
  confirmations: Array<{ owner: string; signature: string }>;
}

const vectors = (
  JSON.parse(readFileSync(join(import.meta.dir, "fixtures", "safe-tx-vectors.json"), "utf8")) as {
    vectors: Vector[];
  }
).vectors;

const SAFE: Address = "0x5afe5afE5afE5afE5afE5aFe5aFe5Afe5Afe5AfE";
const CHAIN_ID = 8453;

function ownerKeys(count: number) {
  return Array.from({ length: count }, () => privateKeyToAccount(generatePrivateKey())).sort(
    (a, b) => (hexToBigInt(a.address) < hexToBigInt(b.address) ? -1 : 1),
  );
}

describe("Safe EIP-712 hashing", () => {
  test("typehashes match the Safe singleton constants", () => {
    expect(SAFE_TX_TYPEHASH).toBe(
      "0xbb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8",
    );
    expect(SAFE_DOMAIN_SEPARATOR_TYPEHASH).toBe(
      "0x47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218",
    );
  });

  for (const vector of vectors) {
    test(`reproduces executed mainnet safeTxHash (Safe ${vector.version}, nonce ${vector.nonce})`, async () => {
      const domain = safeDomain(vector.chainId, vector.safe);
      const tx = normalizeSafeTransaction({ ...vector, data: vector.data ?? "0x" });
      expect(computeSafeTxHash(domain, tx)).toBe(vector.safeTxHash as Hex);

      // Manual abi.encode reconstruction (Safe.encodeTransactionData).
      const structHash = keccak256(
        encodePacked(
          [
            "bytes32",
            "uint256",
            "uint256",
            "bytes32",
            "uint256",
            "uint256",
            "uint256",
            "uint256",
            "uint256",
            "uint256",
            "uint256",
          ],
          [
            SAFE_TX_TYPEHASH,
            hexToBigInt(tx.to),
            tx.value,
            keccak256(tx.data),
            BigInt(tx.operation),
            tx.safeTxGas,
            tx.baseGas,
            tx.gasPrice,
            hexToBigInt(tx.gasToken),
            hexToBigInt(tx.refundReceiver),
            tx.nonce,
          ],
        ),
      );
      const separator = computeSafeDomainSeparator(domain);
      expect(
        keccak256(
          encodePacked(["bytes2", "bytes32", "bytes32"], ["0x1901", separator, structHash]),
        ),
      ).toBe(vector.safeTxHash as Hex);
      expect(keccak256(encodeSafeTxHashPreimage(domain, tx))).toBe(vector.safeTxHash as Hex);

      // Every recorded owner confirmation recovers through our verifier.
      const owners = vector.confirmations.map((confirmation) => confirmation.owner);
      const result = await collectHybridSafeSignatures({
        domain,
        tx,
        owners,
        threshold: owners.length,
        inputs: vector.confirmations.map((confirmation) => ({
          owner: confirmation.owner,
          kind: "eip712" as const,
          signature: confirmation.signature,
          source: "external" as const,
          signerKind: "hardware" as const,
        })),
      });
      expect(result.safeTxHash).toBe(vector.safeTxHash as Hex);
      expect(result.signers.map((owner) => owner.toLowerCase())).toEqual(
        [...owners]
          .map((owner) => owner.toLowerCase())
          .sort((a, b) => (hexToBigInt(a as Hex) < hexToBigInt(b as Hex) ? -1 : 1)),
      );
    });
  }

  test("viem signTypedData over buildSafeTxTypedData matches computeSafeTxHash", async () => {
    const [owner] = ownerKeys(1);
    const domain = safeDomain(CHAIN_ID, SAFE);
    const tx = normalizeSafeTransaction({ to: owner.address, value: "1000", nonce: 7 });
    const typed = buildSafeTxTypedData(domain, tx);
    const signature = await owner.signTypedData({
      domain: typed.domain,
      types: { SafeTx: typed.types.SafeTx },
      primaryType: "SafeTx",
      message: {
        ...typed.message,
        value: 1000n,
        safeTxGas: 0n,
        baseGas: 0n,
        gasPrice: 0n,
        nonce: 7n,
      },
    });
    const verified = await verifySafeSignature({
      domain,
      tx,
      owners: [owner.address],
      input: {
        owner: owner.address,
        kind: "eip712",
        signature,
        source: "steward",
        signerKind: "kms",
      },
    });
    expect(verified.owner).toBe(owner.address);
    expect(isSupportedSafeVersion("1.4.1")).toBe(true);
    expect(isSupportedSafeVersion("1.4.1+L2")).toBe(true);
    expect(isSupportedSafeVersion("1.5.0")).toBe(true);
    expect(isSupportedSafeVersion("1.3.0")).toBe(false);
  });

  test("normalisation rejects malformed SafeTx fields", () => {
    expect(() => normalizeSafeTransaction({ to: "0x1234", nonce: 0 })).toThrow(
      SafeOrchestratorError,
    );
    expect(() => normalizeSafeTransaction({ to: SAFE, nonce: "-1" })).toThrow(/uint256/);
    expect(() => normalizeSafeTransaction({ to: SAFE, nonce: 0, operation: 2 })).toThrow(
      /operation/,
    );
    expect(() => normalizeSafeTransaction({ to: SAFE, nonce: 0, data: "0xabc" })).toThrow(/hex/);
    expect(() => normalizeSafeTransaction({ to: SAFE, nonce: (1n << 256n).toString() })).toThrow(
      /uint256/,
    );
  });
});

describe("Safe signature collection and packing", () => {
  test("hybrid Steward + hardware quorum packs strictly ascending owners", async () => {
    const owners = ownerKeys(3);
    const domain = safeDomain(CHAIN_ID, SAFE);
    const tx = normalizeSafeTransaction({ to: owners[0].address, value: "5", nonce: 3 });
    const hash = computeSafeTxHash(domain, tx);
    // Submit in reverse order and with a duplicate.
    const sigHigh = await owners[2].sign({ hash });
    const sigLow = await owners[0].sign({ hash });
    const result = await collectHybridSafeSignatures({
      domain,
      tx,
      owners: owners.map((owner) => owner.address),
      threshold: 2,
      inputs: [
        {
          owner: owners[2].address,
          kind: "eip712",
          signature: sigHigh,
          source: "external",
          signerKind: "hardware",
        },
        {
          owner: owners[0].address,
          kind: "eip712",
          signature: sigLow,
          source: "steward",
          signerKind: "local",
        },
        {
          owner: owners[2].address.toLowerCase(),
          kind: "eip712",
          signature: sigHigh,
          source: "external",
          signerKind: "hardware",
        },
      ],
    });
    expect(result.signers).toEqual([owners[0].address, owners[2].address]);
    expect(size(result.signatures)).toBe(130);
    expect(slice(result.signatures, 0, 65)).toBe(sigLow);
    expect(slice(result.signatures, 65, 130)).toBe(sigHigh);
  });

  test("eth_sign signatures are packed with v + 4", async () => {
    const [owner] = ownerKeys(1);
    const domain = safeDomain(CHAIN_ID, SAFE);
    const tx = normalizeSafeTransaction({ to: owner.address, nonce: 1 });
    const hash = computeSafeTxHash(domain, tx);
    const signature = await owner.signMessage({ message: { raw: hash } });
    const verified = await verifySafeSignature({
      domain,
      tx,
      owners: [owner.address],
      input: {
        owner: owner.address,
        kind: "eth_sign",
        signature,
        source: "external",
        signerKind: "passkey",
      },
    });
    const v = Number.parseInt(verified.signature.slice(130, 132), 16);
    expect(v).toBeGreaterThan(30);
  });

  test("rejects signatures that do not recover the claimed owner or come from non-owners", async () => {
    const owners = ownerKeys(3);
    const outsider = privateKeyToAccount(generatePrivateKey());
    const domain = safeDomain(CHAIN_ID, SAFE);
    const tx = normalizeSafeTransaction({ to: SAFE, nonce: 0 });
    const hash = computeSafeTxHash(domain, tx);
    const ownerList = owners.map((owner) => owner.address);
    await expect(
      verifySafeSignature({
        domain,
        tx,
        owners: ownerList,
        input: {
          owner: owners[1].address,
          kind: "eip712",
          signature: await owners[0].sign({ hash }),
          source: "external",
          signerKind: "hardware",
        },
      }),
    ).rejects.toMatchObject({ code: "signature_mismatch" });
    await expect(
      verifySafeSignature({
        domain,
        tx,
        owners: ownerList,
        input: {
          owner: outsider.address,
          kind: "eip712",
          signature: await outsider.sign({ hash }),
          source: "external",
          signerKind: "hardware",
        },
      }),
    ).rejects.toMatchObject({ code: "unknown_owner" });
    await expect(
      verifySafeSignature({
        domain,
        tx,
        owners: ownerList,
        input: {
          owner: owners[0].address,
          kind: "eip712",
          signature: await owners[0].sign({ hash }),
          source: "steward",
          signerKind: "hardware",
        },
      }),
    ).rejects.toMatchObject({ code: "invalid_signature" });
  });

  test("enforces the quorum threshold", async () => {
    const owners = ownerKeys(3);
    const domain = safeDomain(CHAIN_ID, SAFE);
    const tx = normalizeSafeTransaction({ to: SAFE, nonce: 0 });
    const hash = computeSafeTxHash(domain, tx);
    const verified = await verifySafeSignature({
      domain,
      tx,
      owners: owners.map((owner) => owner.address),
      input: {
        owner: owners[1].address,
        kind: "eip712",
        signature: await owners[1].sign({ hash }),
        source: "steward",
        signerKind: "hsm",
      },
    });
    expect(() =>
      packSafeSignatures({
        signatures: [verified, verified],
        owners: owners.map((o) => o.address),
        threshold: 2,
      }),
    ).toThrow(/quorum not met: 1 of 2/);
  });

  test("ERC-1271 contract owner is packed as v=0 with an appended dynamic segment", async () => {
    const owners = ownerKeys(2);
    const contractOwner = getAddress("0x00000000000000000000000000000000000c0de1");
    const allOwners = [...owners.map((owner) => owner.address), contractOwner];
    const domain = safeDomain(CHAIN_ID, SAFE);
    const tx = normalizeSafeTransaction({ to: SAFE, nonce: 4 });
    const hash = computeSafeTxHash(domain, tx);
    const contractSignature: Hex = "0xdeadbeefcafe";
    const calls: Array<{ functionName: string; args?: readonly unknown[] }> = [];
    const client: SafeReadClient = {
      async readContract(args) {
        calls.push({ functionName: args.functionName, args: args.args });
        const [first, signature] = args.args as [Hex, Hex];
        if (signature !== contractSignature) return "0xffffffff";
        if (first === hash) return EIP1271_MAGIC_VALUE;
        if (keccak256(first) === hash) return EIP1271_LEGACY_MAGIC_VALUE;
        return "0xffffffff";
      },
    };
    const erc1271Verifier = createErc1271Verifier(() => client);

    for (const safeVersion of ["1.4.1", "1.5.0"]) {
      const result = await collectHybridSafeSignatures({
        domain,
        tx,
        owners: allOwners,
        threshold: 2,
        safeVersion,
        erc1271Verifier,
        inputs: [
          {
            owner: contractOwner,
            kind: "contract",
            signature: contractSignature,
            source: "external",
            signerKind: "contract",
          },
          {
            owner: owners[1].address,
            kind: "eip712",
            signature: await owners[1].sign({ hash }),
            source: "steward",
            signerKind: "kms",
          },
        ],
      });
      // The contract owner (0x...c0de1) sorts first.
      expect(result.signers[0]).toBe(contractOwner);
      expect(unpackSafeSignatureOwners(result.signatures, 2)[0]).toBe(contractOwner);
      const staticEntry = slice(result.signatures, 0, 65);
      expect(hexToBigInt(slice(staticEntry, 32, 64))).toBe(130n); // offset past 2 static parts
      expect(slice(staticEntry, 64, 65)).toBe("0x00");
      expect(hexToBigInt(slice(result.signatures, 130, 162))).toBe(6n);
      expect(slice(result.signatures, 162)).toBe(contractSignature);
    }

    await expect(
      verifySafeSignature({
        domain,
        tx,
        owners: allOwners,
        erc1271Verifier,
        input: {
          owner: contractOwner,
          kind: "contract",
          signature: "0x01",
          source: "external",
          signerKind: "contract",
        },
      }),
    ).rejects.toMatchObject({ code: "contract_signature_rejected" });
    await expect(
      verifySafeSignature({
        domain,
        tx,
        owners: allOwners,
        input: {
          owner: contractOwner,
          kind: "contract",
          signature: contractSignature,
          source: "external",
          signerKind: "contract",
        },
      }),
    ).rejects.toMatchObject({ code: "contract_signature_rejected" });
    expect(calls.length).toBeGreaterThan(0);
  });
});

describe("Safe on-chain governance preflight", () => {
  const owners: Address[] = [
    "0x1111111111111111111111111111111111111111",
    "0x2222222222222222222222222222222222222222",
    "0x3333333333333333333333333333333333333333",
  ];
  function client(state: {
    owners: Address[];
    threshold: bigint;
    nonce: bigint;
    chainId?: number;
    fail?: boolean;
  }): SafeReadClient {
    return {
      async getChainId() {
        return state.chainId ?? CHAIN_ID;
      },
      async readContract(args) {
        if (state.fail) throw new Error("rpc down");
        if (args.functionName === "getOwners") return state.owners;
        if (args.functionName === "getThreshold") return state.threshold;
        if (args.functionName === "nonce") return state.nonce;
        if (args.functionName === "VERSION") return "1.4.1";
        throw new Error("unexpected");
      },
    };
  }

  test("passes when configured owners and threshold match", async () => {
    const result = await verifySafeOnchainGovernance({
      client: client({ owners, threshold: 2n, nonce: 5n }),
      chainId: CHAIN_ID,
      safeAddress: SAFE,
      expectedOwners: [...owners].reverse().map((o) => o.toLowerCase()),
      expectedThreshold: 2,
      proposalNonce: 5n,
      expectedVersion: "1.4.1+L2",
    });
    expect(result).toMatchObject({ ok: true, threshold: 2, nonce: 5n, version: "1.4.1" });
  });

  test("fails closed on drift, consumed nonce, chain mismatch, and RPC outage", async () => {
    const base = {
      chainId: CHAIN_ID,
      safeAddress: SAFE,
      expectedOwners: owners,
      expectedThreshold: 2,
    };
    expect(
      await verifySafeOnchainGovernance({
        ...base,
        client: client({ owners: owners.slice(0, 2), threshold: 2n, nonce: 0n }),
      }),
    ).toMatchObject({ ok: false, reason: "owners_drift" });
    expect(
      await verifySafeOnchainGovernance({
        ...base,
        client: client({ owners, threshold: 3n, nonce: 0n }),
      }),
    ).toMatchObject({ ok: false, reason: "threshold_drift" });
    expect(
      await verifySafeOnchainGovernance({
        ...base,
        proposalNonce: 1n,
        client: client({ owners, threshold: 2n, nonce: 2n }),
      }),
    ).toMatchObject({ ok: false, reason: "nonce_consumed" });
    expect(
      await verifySafeOnchainGovernance({
        ...base,
        client: client({ owners, threshold: 2n, nonce: 0n, chainId: 1 }),
      }),
    ).toMatchObject({ ok: false, reason: "chain_mismatch" });
    expect(
      await verifySafeOnchainGovernance({
        ...base,
        client: client({ owners, threshold: 2n, nonce: 0n, fail: true }),
      }),
    ).toMatchObject({ ok: false, reason: "rpc_unavailable" });
    expect(await verifySafeOnchainGovernance({ ...base, client: null })).toMatchObject({
      ok: false,
      reason: "rpc_unavailable",
    });
  });
});

describe("Safe calldata decoding", () => {
  const erc20 = parseAbi([
    "function transfer(address to, uint256 amount)",
    "function approve(address spender, uint256 amount)",
  ]);
  const safeAbi = parseAbi([
    "function addOwnerWithThreshold(address owner, uint256 _threshold)",
    "function removeOwner(address prevOwner, address owner, uint256 _threshold)",
    "function swapOwner(address prevOwner, address oldOwner, address newOwner)",
    "function changeThreshold(uint256 _threshold)",
    "function execTransaction(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, bytes signatures)",
    "function multiSend(bytes transactions)",
  ]);
  const token: Address = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
  const recipient: Address = "0x4444444444444444444444444444444444444444";

  test("decodes ERC-20 transfer/approve and native/empty calls", () => {
    const transfer = decodeSafeTransactionCalldata({
      to: token,
      value: 0n,
      operation: 0,
      data: encodeFunctionData({ abi: erc20, functionName: "transfer", args: [recipient, 25n] }),
    });
    expect(transfer).toMatchObject({
      kind: "erc20-transfer",
      args: { to: recipient, amount: "25" },
    });
    const approve = decodeSafeTransactionCalldata({
      to: token,
      value: 0n,
      operation: 0,
      data: encodeFunctionData({ abi: erc20, functionName: "approve", args: [recipient, 9n] }),
    });
    expect(approve).toMatchObject({
      kind: "erc20-approve",
      args: { spender: recipient, amount: "9" },
    });
    expect(
      decodeSafeTransactionCalldata({ to: recipient, value: 1n, data: "0x", operation: 0 }).kind,
    ).toBe("native-transfer");
    expect(
      decodeSafeTransactionCalldata({ to: recipient, value: 0n, data: "0x", operation: 0 }).kind,
    ).toBe("empty");
  });

  test("flags Safe governance changes", () => {
    const cases = [
      [
        "safe-add-owner",
        encodeFunctionData({
          abi: safeAbi,
          functionName: "addOwnerWithThreshold",
          args: [recipient, 2n],
        }),
      ],
      [
        "safe-remove-owner",
        encodeFunctionData({
          abi: safeAbi,
          functionName: "removeOwner",
          args: [SAFE, recipient, 1n],
        }),
      ],
      [
        "safe-swap-owner",
        encodeFunctionData({
          abi: safeAbi,
          functionName: "swapOwner",
          args: [SAFE, recipient, token],
        }),
      ],
      [
        "safe-change-threshold",
        encodeFunctionData({ abi: safeAbi, functionName: "changeThreshold", args: [3n] }),
      ],
    ] as const;
    for (const [kind, data] of cases) {
      const summary = decodeSafeTransactionCalldata({ to: SAFE, value: 0n, data, operation: 0 });
      expect(summary.kind).toBe(kind);
      expect(summary.governanceChange).toBe(true);
    }
  });

  test("unpacks MultiSend batches and nested execTransaction", () => {
    const changeThreshold = encodeFunctionData({
      abi: safeAbi,
      functionName: "changeThreshold",
      args: [1n],
    });
    const transfer = encodeFunctionData({
      abi: erc20,
      functionName: "transfer",
      args: [recipient, 7n],
    });
    const packed = encodePacked(
      [
        "uint8",
        "address",
        "uint256",
        "uint256",
        "bytes",
        "uint8",
        "address",
        "uint256",
        "uint256",
        "bytes",
        "uint8",
        "address",
        "uint256",
        "uint256",
        "bytes",
      ],
      [
        0,
        token,
        0n,
        BigInt(size(transfer)),
        transfer,
        0,
        SAFE,
        0n,
        BigInt(size(changeThreshold)),
        changeThreshold,
        0,
        recipient,
        3n,
        0n,
        "0x",
      ],
    );
    const summary = decodeSafeTransactionCalldata({
      to: "0x40A2aCCbd92BCA938b02010E17A5b8929b49130D",
      value: 0n,
      operation: 1,
      data: encodeFunctionData({ abi: safeAbi, functionName: "multiSend", args: [packed] }),
    });
    expect(summary.kind).toBe("multisend");
    expect(summary.calls?.map((call) => call.kind)).toEqual([
      "erc20-transfer",
      "safe-change-threshold",
      "native-transfer",
    ]);
    expect(summary.governanceChange).toBe(true);
    expect(summary.delegateCall).toBe(true);

    const exec = decodeSafeTransactionCalldata({
      to: SAFE,
      value: 0n,
      operation: 0,
      data: encodeFunctionData({
        abi: safeAbi,
        functionName: "execTransaction",
        args: [token, 0n, transfer, 0, 0n, 0n, 0n, SAFE, SAFE, "0x"],
      }),
    });
    expect(exec.kind).toBe("safe-exec-transaction");
    expect(exec.calls?.[0].kind).toBe("erc20-transfer");

    const truncated = decodeSafeTransactionCalldata({
      to: SAFE,
      value: 0n,
      operation: 0,
      data: encodeFunctionData({ abi: safeAbi, functionName: "multiSend", args: ["0x00ab"] }),
    });
    expect(truncated.truncated).toBeDefined();
  });

  test("decodes the recorded mainnet MultiSend vector without throwing", () => {
    const vector = vectors.find((entry) => entry.version === "1.4.1");
    if (!vector?.data) throw new Error("fixture missing");
    const summary = decodeSafeTransactionCalldata(
      normalizeSafeTransaction({ ...vector, data: vector.data }),
    );
    expect(summary.kind).toBe("multisend");
    expect((summary.calls ?? []).length).toBeGreaterThan(1);
  });

  test("falls back for unknown selectors", () => {
    const summary = decodeSafeTransactionCalldata({
      to: SAFE,
      value: 0n,
      data: "0x12345678ff",
      operation: 0,
    });
    expect(summary).toMatchObject({
      kind: "unknown",
      selector: "0x12345678",
      governanceChange: false,
    });
    expect(keccak256(toBytes("x"))).toBeDefined();
  });
});

// Type-level guard: VerifiedSafeSignature is part of the public surface.
const _typeCheck: VerifiedSafeSignature | null = null;
void _typeCheck;
