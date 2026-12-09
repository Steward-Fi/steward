/**
 * Safe (v1.4.1+) multisig orchestration primitives.
 *
 * This module is deliberately pure: it never touches the database, never
 * holds key material, and never broadcasts. It provides the building blocks a
 * caller needs to run a hybrid Safe quorum where some owners are
 * Steward-managed signers (local / KMS / HSM custody), some are external
 * hardware or passkey wallets, and some are ERC-1271 contract owners:
 *
 *   - canonical EIP-712 `SafeTx` domain, struct hash and `safeTxHash`
 *     (byte-identical to `Safe.getTransactionHash` in v1.4.1 / v1.5.0),
 *   - a bounded calldata decoder that summarises what a SafeTx will do
 *     (token movement, owner/threshold governance changes, MultiSend batches),
 *   - signature verification + the strict packing format `checkNSignatures`
 *     expects (owners sorted strictly ascending, contract signatures as
 *     `v = 0` static parts with an appended dynamic segment),
 *   - a fail-closed on-chain governance preflight comparing the configured
 *     owners / threshold with the live contract state.
 */

import {
  type Address,
  concat,
  decodeAbiParameters,
  decodeFunctionData,
  getAddress,
  type Hex,
  hashDomain,
  hashMessage,
  hashStruct,
  hashTypedData,
  hexToBigInt,
  isAddress,
  isHex,
  keccak256,
  numberToHex,
  pad,
  parseAbi,
  recoverAddress,
  size,
  slice,
  toBytes,
} from "viem";

// ─── Canonical constants ─────────────────────────────────────────────────────

export const SAFE_TX_TYPE_STRING =
  "SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)";

/** `keccak256(SAFE_TX_TYPE_STRING)`, identical to `Safe.SAFE_TX_TYPEHASH`. */
export const SAFE_TX_TYPEHASH: Hex = keccak256(toBytes(SAFE_TX_TYPE_STRING));

/** `keccak256("EIP712Domain(uint256 chainId,address verifyingContract)")`. */
export const SAFE_DOMAIN_SEPARATOR_TYPEHASH: Hex = keccak256(
  toBytes("EIP712Domain(uint256 chainId,address verifyingContract)"),
);

export const SAFE_EIP712_DOMAIN_FIELDS = [
  { name: "chainId", type: "uint256" },
  { name: "verifyingContract", type: "address" },
] as const;

export const SAFE_TX_EIP712_TYPES = {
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
} as const;

/** EIP-1271 magic value for `isValidSignature(bytes32,bytes)` (Safe >= 1.5.0). */
export const EIP1271_MAGIC_VALUE: Hex = "0x1626ba7e";
/** Legacy magic value for `isValidSignature(bytes,bytes)` (Safe 1.3.0 / 1.4.1). */
export const EIP1271_LEGACY_MAGIC_VALUE: Hex = "0x20c13b0b";

export const SAFE_ZERO_ADDRESS: Address = "0x0000000000000000000000000000000000000000";
const SENTINEL_OWNERS = "0x0000000000000000000000000000000000000001";
const MAX_UINT256 = (1n << 256n) - 1n;
/** Upper bound on SafeTx calldata accepted by the orchestrator (128 KiB). */
export const MAX_SAFE_TX_DATA_BYTES = 128 * 1024;
const MAX_CONTRACT_SIGNATURE_BYTES = 8 * 1024;
const MAX_DECODE_DEPTH = 3;
const MAX_MULTISEND_CALLS = 256;
const SUPPORTED_SAFE_VERSION = /^1\.(4\.1|5\.\d+)(\+L2)?$/;

export class SafeOrchestratorError extends Error {
  constructor(
    message: string,
    readonly code:
      | "invalid_transaction"
      | "invalid_signature"
      | "unknown_owner"
      | "signature_mismatch"
      | "contract_signature_rejected"
      | "quorum_not_met"
      | "invalid_safe_config"
      | "unsupported_version",
  ) {
    super(message);
    this.name = "SafeOrchestratorError";
  }
}

// ─── SafeTx model ────────────────────────────────────────────────────────────

export type SafeOperation = 0 | 1;

export interface SafeTransactionData {
  to: Address;
  value: bigint;
  data: Hex;
  operation: SafeOperation;
  safeTxGas: bigint;
  baseGas: bigint;
  gasPrice: bigint;
  gasToken: Address;
  refundReceiver: Address;
  nonce: bigint;
}

/** Loose input accepted from JSON bodies (decimal strings for uint256). */
export interface SafeTransactionInput {
  to: string;
  value?: string | number | bigint;
  data?: string;
  operation?: number;
  safeTxGas?: string | number | bigint;
  baseGas?: string | number | bigint;
  gasPrice?: string | number | bigint;
  gasToken?: string;
  refundReceiver?: string;
  nonce: string | number | bigint;
}

function parseUint256(value: unknown, field: string): bigint {
  let parsed: bigint;
  if (typeof value === "bigint") parsed = value;
  else if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new SafeOrchestratorError(`${field} must be a safe integer`, "invalid_transaction");
    }
    parsed = BigInt(value);
  } else if (typeof value === "string" && /^(0|[1-9]\d{0,77})$/.test(value)) {
    parsed = BigInt(value);
  } else {
    throw new SafeOrchestratorError(`${field} must be a decimal uint256`, "invalid_transaction");
  }
  if (parsed < 0n || parsed > MAX_UINT256) {
    throw new SafeOrchestratorError(`${field} is out of uint256 range`, "invalid_transaction");
  }
  return parsed;
}

function parseAddress(value: unknown, field: string): Address {
  if (typeof value !== "string" || !isAddress(value, { strict: false })) {
    throw new SafeOrchestratorError(`${field} must be an EVM address`, "invalid_transaction");
  }
  return getAddress(value);
}

/** Strictly normalise a SafeTx input. Throws `SafeOrchestratorError`. */
export function normalizeSafeTransaction(input: SafeTransactionInput): SafeTransactionData {
  if (!input || typeof input !== "object") {
    throw new SafeOrchestratorError("transaction must be an object", "invalid_transaction");
  }
  const data = input.data ?? "0x";
  if (typeof data !== "string" || !isHex(data, { strict: true }) || data.length % 2 !== 0) {
    throw new SafeOrchestratorError(
      "data must be 0x-prefixed even-length hex",
      "invalid_transaction",
    );
  }
  if ((data.length - 2) / 2 > MAX_SAFE_TX_DATA_BYTES) {
    throw new SafeOrchestratorError("data exceeds the maximum SafeTx size", "invalid_transaction");
  }
  const operation = input.operation ?? 0;
  if (operation !== 0 && operation !== 1) {
    throw new SafeOrchestratorError(
      "operation must be 0 (call) or 1 (delegatecall)",
      "invalid_transaction",
    );
  }
  return {
    to: parseAddress(input.to, "to"),
    value: parseUint256(input.value ?? 0n, "value"),
    data: data.toLowerCase() as Hex,
    operation,
    safeTxGas: parseUint256(input.safeTxGas ?? 0n, "safeTxGas"),
    baseGas: parseUint256(input.baseGas ?? 0n, "baseGas"),
    gasPrice: parseUint256(input.gasPrice ?? 0n, "gasPrice"),
    gasToken: parseAddress(input.gasToken ?? SAFE_ZERO_ADDRESS, "gasToken"),
    refundReceiver: parseAddress(input.refundReceiver ?? SAFE_ZERO_ADDRESS, "refundReceiver"),
    nonce: parseUint256(input.nonce, "nonce"),
  };
}

export interface SafeDomain {
  chainId: number;
  verifyingContract: Address;
}

export function safeDomain(chainId: number, safeAddress: string): SafeDomain {
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    throw new SafeOrchestratorError("chainId must be a positive integer", "invalid_safe_config");
  }
  return { chainId, verifyingContract: parseAddress(safeAddress, "safeAddress") };
}

export function computeSafeDomainSeparator(domain: SafeDomain): Hex {
  return hashDomain({
    domain: { chainId: BigInt(domain.chainId), verifyingContract: domain.verifyingContract },
    types: { EIP712Domain: [...SAFE_EIP712_DOMAIN_FIELDS] },
  });
}

function safeTxMessage(tx: SafeTransactionData) {
  return {
    to: tx.to,
    value: tx.value,
    data: tx.data,
    operation: tx.operation,
    safeTxGas: tx.safeTxGas,
    baseGas: tx.baseGas,
    gasPrice: tx.gasPrice,
    gasToken: tx.gasToken,
    refundReceiver: tx.refundReceiver,
    nonce: tx.nonce,
  };
}

export function computeSafeTxStructHash(tx: SafeTransactionData): Hex {
  return hashStruct({
    data: safeTxMessage(tx),
    primaryType: "SafeTx",
    types: SAFE_TX_EIP712_TYPES,
  });
}

/** `Safe.getTransactionHash(...)` for v1.4.1 / v1.5.0. */
export function computeSafeTxHash(domain: SafeDomain, tx: SafeTransactionData): Hex {
  return hashTypedData({
    domain: { chainId: domain.chainId, verifyingContract: domain.verifyingContract },
    types: SAFE_TX_EIP712_TYPES,
    primaryType: "SafeTx",
    message: safeTxMessage(tx),
  });
}

/**
 * `0x19 || 0x01 || domainSeparator || safeTxStructHash`: the `data` bytes a
 * Safe v1.4.1 passes to a legacy contract owner's `isValidSignature(bytes,bytes)`.
 */
export function encodeSafeTxHashPreimage(domain: SafeDomain, tx: SafeTransactionData): Hex {
  return concat(["0x1901", computeSafeDomainSeparator(domain), computeSafeTxStructHash(tx)]);
}

/** JSON-friendly EIP-712 payload a signer (vault, hardware wallet) can sign. */
export function buildSafeTxTypedData(domain: SafeDomain, tx: SafeTransactionData) {
  return {
    domain: { chainId: domain.chainId, verifyingContract: domain.verifyingContract },
    types: {
      EIP712Domain: [...SAFE_EIP712_DOMAIN_FIELDS],
      SafeTx: [...SAFE_TX_EIP712_TYPES.SafeTx],
    },
    primaryType: "SafeTx" as const,
    message: {
      to: tx.to,
      value: tx.value.toString(),
      data: tx.data,
      operation: tx.operation,
      safeTxGas: tx.safeTxGas.toString(),
      baseGas: tx.baseGas.toString(),
      gasPrice: tx.gasPrice.toString(),
      gasToken: tx.gasToken,
      refundReceiver: tx.refundReceiver,
      nonce: tx.nonce.toString(),
    },
  };
}

export function isSupportedSafeVersion(version: string): boolean {
  return SUPPORTED_SAFE_VERSION.test(version);
}

// ─── Calldata decoding ───────────────────────────────────────────────────────

const ERC20_ABI = parseAbi([
  "function transfer(address to, uint256 amount) returns (bool)",
  "function approve(address spender, uint256 amount) returns (bool)",
]);

const SAFE_ADMIN_ABI = parseAbi([
  "function execTransaction(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, bytes signatures) payable returns (bool)",
  "function addOwnerWithThreshold(address owner, uint256 _threshold)",
  "function removeOwner(address prevOwner, address owner, uint256 _threshold)",
  "function swapOwner(address prevOwner, address oldOwner, address newOwner)",
  "function changeThreshold(uint256 _threshold)",
]);

const MULTISEND_ABI = parseAbi(["function multiSend(bytes transactions) payable"]);

export type SafeCallKind =
  | "empty"
  | "native-transfer"
  | "erc20-transfer"
  | "erc20-approve"
  | "safe-exec-transaction"
  | "safe-add-owner"
  | "safe-remove-owner"
  | "safe-swap-owner"
  | "safe-change-threshold"
  | "multisend"
  | "unknown";

export interface SafeCallSummary {
  kind: SafeCallKind;
  to: Address;
  value: string;
  operation: SafeOperation;
  selector: Hex | null;
  functionName?: string;
  args?: Record<string, string>;
  calls?: SafeCallSummary[];
  /** True when this call (or any nested call) modifies Safe owners/threshold. */
  governanceChange: boolean;
  /** True when this call (or any nested call) is a delegatecall. */
  delegateCall: boolean;
  /** Set when decoding stopped early (depth / size / malformed batch). */
  truncated?: string;
}

interface DecodeInput {
  to: Address;
  value: bigint;
  data: Hex;
  operation: SafeOperation;
}

function summarizeArgs(
  names: readonly string[],
  values: readonly unknown[],
): Record<string, string> {
  const out: Record<string, string> = {};
  names.forEach((name, index) => {
    const value = values[index];
    out[name] = typeof value === "bigint" ? value.toString() : String(value);
  });
  return out;
}

function decodeMultiSendPayload(payload: Hex, depth: number): SafeCallSummary[] | string {
  const bytes = toBytes(payload);
  const calls: SafeCallSummary[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    if (calls.length >= MAX_MULTISEND_CALLS) return "multisend batch exceeds call limit";
    // operation (1) + to (20) + value (32) + dataLength (32)
    if (offset + 85 > bytes.length) return "malformed multisend entry header";
    const operation = bytes[offset];
    if (operation !== 0 && operation !== 1) return "invalid multisend operation";
    const to = getAddress(slice(payload, offset + 1, offset + 21));
    const value = hexToBigInt(slice(payload, offset + 21, offset + 53));
    const dataLength = hexToBigInt(slice(payload, offset + 53, offset + 85));
    const start = offset + 85;
    if (dataLength > BigInt(bytes.length - start)) return "multisend entry data overflows batch";
    const end = start + Number(dataLength);
    const data: Hex = end > start ? slice(payload, start, end) : "0x";
    calls.push(decodeCall({ to, value, data, operation }, depth + 1));
    offset = end;
  }
  return calls;
}

function decodeCall(input: DecodeInput, depth: number): SafeCallSummary {
  const base: SafeCallSummary = {
    kind: "unknown",
    to: input.to,
    value: input.value.toString(),
    operation: input.operation,
    selector: null,
    governanceChange: false,
    delegateCall: input.operation === 1,
  };
  if (input.data === "0x" || input.data.length === 2) {
    return { ...base, kind: input.value > 0n ? "native-transfer" : "empty" };
  }
  if (size(input.data) < 4) return { ...base, truncated: "calldata shorter than a selector" };
  const selector = slice(input.data, 0, 4);
  base.selector = selector;
  if (depth > MAX_DECODE_DEPTH) return { ...base, truncated: "maximum decode depth reached" };

  try {
    const erc20 = decodeFunctionData({ abi: ERC20_ABI, data: input.data });
    const args = erc20.args as readonly unknown[];
    if (erc20.functionName === "transfer") {
      return {
        ...base,
        kind: "erc20-transfer",
        functionName: "transfer",
        args: summarizeArgs(["to", "amount"], args),
      };
    }
    return {
      ...base,
      kind: "erc20-approve",
      functionName: "approve",
      args: summarizeArgs(["spender", "amount"], args),
    };
  } catch {
    // not an ERC-20 call
  }

  try {
    const decoded = decodeFunctionData({ abi: MULTISEND_ABI, data: input.data });
    const [transactions] = decoded.args as readonly [Hex];
    const calls = decodeMultiSendPayload(transactions, depth);
    if (typeof calls === "string") {
      return { ...base, kind: "multisend", functionName: "multiSend", truncated: calls, calls: [] };
    }
    return {
      ...base,
      kind: "multisend",
      functionName: "multiSend",
      calls,
      governanceChange: calls.some((call) => call.governanceChange),
      delegateCall: base.delegateCall || calls.some((call) => call.delegateCall),
    };
  } catch {
    // not a MultiSend batch
  }

  try {
    const decoded = decodeFunctionData({ abi: SAFE_ADMIN_ABI, data: input.data });
    const args = decoded.args as readonly unknown[];
    switch (decoded.functionName) {
      case "execTransaction": {
        const innerOperation = Number(args[3]);
        const inner = decodeCall(
          {
            to: getAddress(args[0] as string),
            value: args[1] as bigint,
            data: args[2] as Hex,
            operation: innerOperation === 1 ? 1 : 0,
          },
          depth + 1,
        );
        return {
          ...base,
          kind: "safe-exec-transaction",
          functionName: "execTransaction",
          args: summarizeArgs(
            [
              "to",
              "value",
              "operation",
              "safeTxGas",
              "baseGas",
              "gasPrice",
              "gasToken",
              "refundReceiver",
            ],
            [args[0], args[1], args[3], args[4], args[5], args[6], args[7], args[8]],
          ),
          calls: [inner],
          governanceChange: inner.governanceChange,
          delegateCall: base.delegateCall || inner.delegateCall,
        };
      }
      case "addOwnerWithThreshold":
        return {
          ...base,
          kind: "safe-add-owner",
          functionName: decoded.functionName,
          args: summarizeArgs(["owner", "threshold"], args),
          governanceChange: true,
        };
      case "removeOwner":
        return {
          ...base,
          kind: "safe-remove-owner",
          functionName: decoded.functionName,
          args: summarizeArgs(["prevOwner", "owner", "threshold"], args),
          governanceChange: true,
        };
      case "swapOwner":
        return {
          ...base,
          kind: "safe-swap-owner",
          functionName: decoded.functionName,
          args: summarizeArgs(["prevOwner", "oldOwner", "newOwner"], args),
          governanceChange: true,
        };
      case "changeThreshold":
        return {
          ...base,
          kind: "safe-change-threshold",
          functionName: decoded.functionName,
          args: summarizeArgs(["threshold"], args),
          governanceChange: true,
        };
    }
  } catch {
    // unknown selector
  }
  return base;
}

/** Human-reviewable summary of what a SafeTx will execute. Never throws. */
export function decodeSafeTransactionCalldata(
  tx: Pick<SafeTransactionData, "to" | "value" | "data" | "operation">,
): SafeCallSummary {
  return decodeCall({ to: tx.to, value: tx.value, data: tx.data, operation: tx.operation }, 0);
}

// ─── Signatures ──────────────────────────────────────────────────────────────

/** Who controls the signing key. Steward kinds are custody Steward operates. */
export type SafeSignerSource = "steward" | "external";
export type SafeSignerKind =
  | "local"
  | "kms"
  | "hsm"
  | "hardware"
  | "passkey"
  | "external-eoa"
  | "contract";

export const STEWARD_SIGNER_KINDS: ReadonlySet<SafeSignerKind> = new Set(["local", "kms", "hsm"]);

export interface SafeSignatureInput {
  /** Claimed owner address. Must match recovery (or the ERC-1271 contract). */
  owner: string;
  /**
   * `eip712`: 65-byte r||s||v over the SafeTx hash (v 27/28).
   * `eth_sign`: 65-byte personal_sign over the SafeTx hash (packed with v + 4).
   * `contract`: arbitrary ERC-1271 signature bytes for a contract owner.
   */
  kind: "eip712" | "eth_sign" | "contract";
  signature: string;
  source: SafeSignerSource;
  signerKind: SafeSignerKind;
  physicalSignerId?: string;
}

export interface VerifiedSafeSignature {
  owner: Address;
  kind: "eip712" | "eth_sign" | "contract";
  /** Bytes to pack: 65-byte ECDSA (v adjusted for eth_sign) or contract signature bytes. */
  signature: Hex;
  source: SafeSignerSource;
  signerKind: SafeSignerKind;
  physicalSignerId?: string;
}

export interface Erc1271CheckArgs {
  chainId: number;
  safeAddress: Address;
  contractOwner: Address;
  safeTxHash: Hex;
  /** `0x1901 || domainSeparator || structHash` (legacy v1.4.1 data argument). */
  preimage: Hex;
  signature: Hex;
  safeVersion: string;
}

/** Returns true only when the contract owner returned its EIP-1271 magic value. */
export type Erc1271Verifier = (args: Erc1271CheckArgs) => Promise<boolean>;

export interface VerifySafeSignatureArgs {
  domain: SafeDomain;
  tx: SafeTransactionData;
  owners: readonly string[];
  input: SafeSignatureInput;
  safeVersion?: string;
  erc1271Verifier?: Erc1271Verifier;
}

function normalizeEcdsaSignature(signature: string): Hex {
  if (
    typeof signature !== "string" ||
    !isHex(signature, { strict: true }) ||
    size(signature) !== 65
  ) {
    throw new SafeOrchestratorError("ECDSA signature must be 65 bytes", "invalid_signature");
  }
  return signature.toLowerCase() as Hex;
}

/**
 * Verify one owner signature for a SafeTx. ECDSA signatures must recover the
 * claimed owner; contract signatures must pass the injected ERC-1271 check.
 * Fails closed with `SafeOrchestratorError` on every mismatch.
 */
export async function verifySafeSignature(
  args: VerifySafeSignatureArgs,
): Promise<VerifiedSafeSignature> {
  const { input } = args;
  if (!input || typeof input !== "object") {
    throw new SafeOrchestratorError("signature must be an object", "invalid_signature");
  }
  if (input.source !== "steward" && input.source !== "external") {
    throw new SafeOrchestratorError("source must be steward or external", "invalid_signature");
  }
  if (input.source === "steward" && !STEWARD_SIGNER_KINDS.has(input.signerKind)) {
    throw new SafeOrchestratorError(
      "Steward-sourced signatures must use a local, kms, or hsm signer kind",
      "invalid_signature",
    );
  }
  if (input.source === "external" && STEWARD_SIGNER_KINDS.has(input.signerKind)) {
    throw new SafeOrchestratorError(
      "external signatures cannot claim a Steward custody signer kind",
      "invalid_signature",
    );
  }
  if (typeof input.owner !== "string" || !isAddress(input.owner, { strict: false })) {
    throw new SafeOrchestratorError("owner must be an EVM address", "invalid_signature");
  }
  const owner = getAddress(input.owner);
  const ownerSet = new Set(args.owners.map((value) => value.toLowerCase()));
  if (!ownerSet.has(owner.toLowerCase())) {
    throw new SafeOrchestratorError("signer is not a configured Safe owner", "unknown_owner");
  }
  const safeTxHash = computeSafeTxHash(args.domain, args.tx);
  const physicalSignerId =
    typeof input.physicalSignerId === "string" && input.physicalSignerId.trim().length > 0
      ? input.physicalSignerId.trim()
      : undefined;
  const common = {
    owner,
    source: input.source,
    signerKind: input.signerKind,
    ...(physicalSignerId ? { physicalSignerId } : {}),
  };

  if (input.kind === "eip712" || input.kind === "eth_sign") {
    if (input.signerKind === "contract") {
      throw new SafeOrchestratorError(
        "contract signers must use kind=contract",
        "invalid_signature",
      );
    }
    const signature = normalizeEcdsaSignature(input.signature);
    const v = Number.parseInt(signature.slice(130, 132), 16);
    if (v !== 27 && v !== 28) {
      throw new SafeOrchestratorError("ECDSA signature v must be 27 or 28", "invalid_signature");
    }
    const digest = input.kind === "eip712" ? safeTxHash : hashMessage({ raw: safeTxHash });
    let recovered: Address;
    try {
      recovered = await recoverAddress({ hash: digest, signature });
    } catch {
      throw new SafeOrchestratorError("signature could not be recovered", "invalid_signature");
    }
    if (recovered.toLowerCase() !== owner.toLowerCase()) {
      throw new SafeOrchestratorError(
        "signature does not recover the claimed owner",
        "signature_mismatch",
      );
    }
    const packed =
      input.kind === "eip712"
        ? signature
        : (concat([slice(signature, 0, 64), numberToHex(v + 4, { size: 1 })]) as Hex);
    return { ...common, kind: input.kind, signature: packed };
  }

  if (input.kind === "contract") {
    if (input.signerKind !== "contract") {
      throw new SafeOrchestratorError(
        "kind=contract requires signerKind=contract",
        "invalid_signature",
      );
    }
    if (
      typeof input.signature !== "string" ||
      !isHex(input.signature, { strict: true }) ||
      input.signature.length % 2 !== 0 ||
      size(input.signature) > MAX_CONTRACT_SIGNATURE_BYTES
    ) {
      throw new SafeOrchestratorError(
        "contract signature must be bounded hex bytes",
        "invalid_signature",
      );
    }
    if (!args.erc1271Verifier) {
      throw new SafeOrchestratorError(
        "ERC-1271 verification is unavailable; refusing contract signature",
        "contract_signature_rejected",
      );
    }
    let valid = false;
    try {
      valid = await args.erc1271Verifier({
        chainId: args.domain.chainId,
        safeAddress: args.domain.verifyingContract,
        contractOwner: owner,
        safeTxHash,
        preimage: encodeSafeTxHashPreimage(args.domain, args.tx),
        signature: input.signature.toLowerCase() as Hex,
        safeVersion: args.safeVersion ?? "1.4.1",
      });
    } catch {
      valid = false;
    }
    if (valid !== true) {
      throw new SafeOrchestratorError(
        "ERC-1271 owner rejected the signature",
        "contract_signature_rejected",
      );
    }
    return { ...common, kind: "contract", signature: input.signature.toLowerCase() as Hex };
  }

  throw new SafeOrchestratorError("unsupported signature kind", "invalid_signature");
}

export interface PackSafeSignaturesArgs {
  signatures: readonly VerifiedSafeSignature[];
  owners: readonly string[];
  threshold: number;
}

export interface PackedSafeSignatures {
  /** Bytes suitable for `execTransaction(..., signatures)`. */
  signatures: Hex;
  /** Owners in packing order (strictly ascending). */
  signers: Address[];
  threshold: number;
}

/**
 * Deduplicate by owner, sort strictly ascending (Safe GS026), enforce the
 * threshold, and emit `checkNSignatures`-compatible bytes. Contract owners are
 * encoded as `{r: owner}{s: offset}{v: 0}` with the dynamic part appended.
 */
export function packSafeSignatures(args: PackSafeSignaturesArgs): PackedSafeSignatures {
  if (!Number.isSafeInteger(args.threshold) || args.threshold < 1) {
    throw new SafeOrchestratorError("threshold must be a positive integer", "invalid_safe_config");
  }
  const ownerSet = new Set(args.owners.map((owner) => owner.toLowerCase()));
  const byOwner = new Map<string, VerifiedSafeSignature>();
  for (const signature of args.signatures) {
    const key = signature.owner.toLowerCase();
    if (!ownerSet.has(key) || key === SENTINEL_OWNERS || key === SAFE_ZERO_ADDRESS) {
      throw new SafeOrchestratorError(
        "signature from a non-owner cannot be packed",
        "unknown_owner",
      );
    }
    if (!byOwner.has(key)) byOwner.set(key, signature);
  }
  const ordered = [...byOwner.values()].sort((a, b) => {
    const left = hexToBigInt(a.owner);
    const right = hexToBigInt(b.owner);
    return left < right ? -1 : left > right ? 1 : 0;
  });
  if (ordered.length < args.threshold) {
    throw new SafeOrchestratorError(
      `quorum not met: ${ordered.length} of ${args.threshold} required owner signatures`,
      "quorum_not_met",
    );
  }

  const staticLength = ordered.length * 65;
  const staticParts: Hex[] = [];
  const dynamicParts: Hex[] = [];
  let dynamicOffset = 0;
  for (const signature of ordered) {
    if (signature.kind === "contract") {
      const length = size(signature.signature);
      staticParts.push(
        concat([
          pad(signature.owner.toLowerCase() as Hex, { size: 32 }),
          numberToHex(staticLength + dynamicOffset, { size: 32 }),
          "0x00",
        ]),
      );
      dynamicParts.push(concat([numberToHex(length, { size: 32 }), signature.signature]));
      dynamicOffset += 32 + length;
    } else {
      staticParts.push(signature.signature);
    }
  }
  return {
    signatures: concat([...staticParts, ...dynamicParts]),
    signers: ordered.map((signature) => signature.owner),
    threshold: args.threshold,
  };
}

export interface CollectSafeSignaturesArgs {
  domain: SafeDomain;
  tx: SafeTransactionData;
  owners: readonly string[];
  threshold: number;
  inputs: readonly SafeSignatureInput[];
  safeVersion?: string;
  erc1271Verifier?: Erc1271Verifier;
}

/**
 * Hybrid collector: verify every Steward / hardware / ERC-1271 signature and
 * pack the quorum. Any invalid input fails the whole collection.
 */
export async function collectHybridSafeSignatures(
  args: CollectSafeSignaturesArgs,
): Promise<PackedSafeSignatures & { verified: VerifiedSafeSignature[]; safeTxHash: Hex }> {
  const verified: VerifiedSafeSignature[] = [];
  for (const input of args.inputs) {
    verified.push(
      await verifySafeSignature({
        domain: args.domain,
        tx: args.tx,
        owners: args.owners,
        input,
        safeVersion: args.safeVersion,
        erc1271Verifier: args.erc1271Verifier,
      }),
    );
  }
  const packed = packSafeSignatures({
    signatures: verified,
    owners: args.owners,
    threshold: args.threshold,
  });
  return { ...packed, verified, safeTxHash: computeSafeTxHash(args.domain, args.tx) };
}

// ─── ERC-1271 via a public client ────────────────────────────────────────────

/** Minimal read-only client surface (a viem `PublicClient` satisfies it). */
export interface SafeReadClient {
  readContract(args: {
    address: Address;
    abi: readonly unknown[];
    functionName: string;
    args?: readonly unknown[];
  }): Promise<unknown>;
  getChainId?: () => Promise<number>;
}

const ERC1271_BYTES32_ABI = parseAbi([
  "function isValidSignature(bytes32 _hash, bytes _signature) view returns (bytes4)",
]);
const ERC1271_BYTES_ABI = parseAbi([
  "function isValidSignature(bytes _data, bytes _signature) view returns (bytes4)",
]);

function usesLegacyContractSignatureCheck(version: string): boolean {
  return /^1\.(3\.0|4\.1)(\+L2)?$/.test(version);
}

/**
 * ERC-1271 verifier matching what the Safe singleton itself will call: Safe
 * 1.4.1 invokes legacy `isValidSignature(bytes,bytes)` with the hash preimage,
 * Safe 1.5.x invokes `isValidSignature(bytes32,bytes)` with the SafeTx hash.
 */
export function createErc1271Verifier(
  clientFor: (chainId: number) => SafeReadClient | null,
): Erc1271Verifier {
  return async (args) => {
    const client = clientFor(args.chainId);
    if (!client) return false;
    if (usesLegacyContractSignatureCheck(args.safeVersion)) {
      const result = await client.readContract({
        address: args.contractOwner,
        abi: ERC1271_BYTES_ABI,
        functionName: "isValidSignature",
        args: [args.preimage, args.signature],
      });
      return typeof result === "string" && result.toLowerCase() === EIP1271_LEGACY_MAGIC_VALUE;
    }
    const result = await client.readContract({
      address: args.contractOwner,
      abi: ERC1271_BYTES32_ABI,
      functionName: "isValidSignature",
      args: [args.safeTxHash, args.signature],
    });
    return typeof result === "string" && result.toLowerCase() === EIP1271_MAGIC_VALUE;
  };
}

// ─── On-chain governance preflight ───────────────────────────────────────────

const SAFE_GOVERNANCE_ABI = parseAbi([
  "function getOwners() view returns (address[])",
  "function getThreshold() view returns (uint256)",
  "function nonce() view returns (uint256)",
  "function VERSION() view returns (string)",
]);

export interface SafeGovernancePreflightArgs {
  client: SafeReadClient | null | undefined;
  chainId: number;
  safeAddress: string;
  expectedOwners: readonly string[];
  expectedThreshold: number;
  /** When provided, the on-chain nonce must not exceed this proposal nonce. */
  proposalNonce?: bigint;
  /** When provided, the on-chain VERSION() must equal this value (ignoring +L2). */
  expectedVersion?: string;
}

export type SafeGovernancePreflightResult =
  | { ok: true; owners: Address[]; threshold: number; nonce: bigint; version: string | null }
  | {
      ok: false;
      reason:
        | "rpc_unavailable"
        | "chain_mismatch"
        | "owners_drift"
        | "threshold_drift"
        | "nonce_consumed"
        | "version_mismatch";
      detail?: string;
      owners?: Address[];
      threshold?: number;
      nonce?: bigint;
    };

/**
 * Compare configured owners / threshold with live Safe state. Fails closed:
 * a missing client, any RPC error, or any drift returns `ok: false`.
 */
export async function verifySafeOnchainGovernance(
  args: SafeGovernancePreflightArgs,
): Promise<SafeGovernancePreflightResult> {
  if (!args.client)
    return { ok: false, reason: "rpc_unavailable", detail: "no RPC client configured" };
  const address = parseAddress(args.safeAddress, "safeAddress");
  let owners: Address[];
  let threshold: bigint;
  let nonce: bigint;
  let version: string | null = null;
  try {
    if (args.client.getChainId) {
      const liveChainId = await args.client.getChainId();
      if (liveChainId !== args.chainId) {
        return { ok: false, reason: "chain_mismatch", detail: `RPC reports chain ${liveChainId}` };
      }
    }
    const [ownersRaw, thresholdRaw, nonceRaw] = await Promise.all([
      args.client.readContract({ address, abi: SAFE_GOVERNANCE_ABI, functionName: "getOwners" }),
      args.client.readContract({ address, abi: SAFE_GOVERNANCE_ABI, functionName: "getThreshold" }),
      args.client.readContract({ address, abi: SAFE_GOVERNANCE_ABI, functionName: "nonce" }),
    ]);
    if (
      !Array.isArray(ownersRaw) ||
      typeof thresholdRaw !== "bigint" ||
      typeof nonceRaw !== "bigint"
    ) {
      return { ok: false, reason: "rpc_unavailable", detail: "unexpected Safe RPC response shape" };
    }
    owners = ownersRaw.map((owner) => getAddress(String(owner)));
    threshold = thresholdRaw;
    nonce = nonceRaw;
    if (args.expectedVersion) {
      const versionRaw = await args.client.readContract({
        address,
        abi: SAFE_GOVERNANCE_ABI,
        functionName: "VERSION",
      });
      version = typeof versionRaw === "string" ? versionRaw : null;
    }
  } catch {
    return { ok: false, reason: "rpc_unavailable", detail: "Safe state could not be read" };
  }

  const expected = new Set(args.expectedOwners.map((owner) => owner.toLowerCase()));
  const live = new Set(owners.map((owner) => owner.toLowerCase()));
  const sameOwners =
    expected.size === live.size &&
    [...expected].every((owner) => live.has(owner)) &&
    owners.length === live.size;
  if (!sameOwners) {
    return { ok: false, reason: "owners_drift", owners, threshold: Number(threshold), nonce };
  }
  if (threshold !== BigInt(args.expectedThreshold)) {
    return { ok: false, reason: "threshold_drift", owners, threshold: Number(threshold), nonce };
  }
  if (args.proposalNonce !== undefined && nonce > args.proposalNonce) {
    return { ok: false, reason: "nonce_consumed", owners, threshold: Number(threshold), nonce };
  }
  if (args.expectedVersion) {
    const strip = (value: string) => value.replace(/\+L2$/, "");
    if (version === null || strip(version) !== strip(args.expectedVersion)) {
      return {
        ok: false,
        reason: "version_mismatch",
        detail: `on-chain VERSION ${version ?? "unknown"}`,
      };
    }
  }
  return { ok: true, owners, threshold: Number(threshold), nonce, version };
}

/** Decode a packed signature blob into its static entries (diagnostics/tests). */
export function unpackSafeSignatureOwners(signatures: Hex, count: number): Address[] {
  const owners: Address[] = [];
  for (let index = 0; index < count; index += 1) {
    const entry = slice(signatures, index * 65, index * 65 + 65);
    const v = Number.parseInt(entry.slice(130, 132), 16);
    if (v === 0 || v === 1) {
      const [owner] = decodeAbiParameters([{ type: "address" }], slice(entry, 0, 32));
      owners.push(getAddress(owner));
    } else {
      owners.push(SAFE_ZERO_ADDRESS);
    }
  }
  return owners;
}
