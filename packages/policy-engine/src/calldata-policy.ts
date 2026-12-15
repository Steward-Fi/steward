import type { ContractAllowlistConfig, PolicyRule } from "@stwd/shared";

/** Maximum uint256 value (2^256 - 1). */
export const MAX_UINT256 = (1n << 256n) - 1n;

/**
 * Threshold at or above which an ERC-20 allowance is classified as a blind /
 * unlimited approval (2^255, covering both MAX_INT256 and MAX_UINT256).
 */
export const UNLIMITED_APPROVAL_THRESHOLD = 1n << 255n;

export const ERC20_SELECTORS = {
  transfer: "0xa9059cbb",
  approve: "0x095ea7b3",
  transferFrom: "0x23b872dd",
  increaseAllowance: "0x39509351",
  permit: "0xd505accf",
  setApprovalForAll: "0xa22cb465",
} as const;

export type DecodedInstitutionalCalldata =
  | {
      kind: "erc20-transfer";
      selector: typeof ERC20_SELECTORS.transfer;
      recipient: string;
      amount: bigint;
    }
  | {
      kind: "erc20-approve";
      selector: typeof ERC20_SELECTORS.approve;
      spender: string;
      amount: bigint;
      unlimited: boolean;
    }
  | {
      kind: "erc20-transfer-from";
      selector: typeof ERC20_SELECTORS.transferFrom;
      from: string;
      recipient: string;
      amount: bigint;
    }
  | {
      kind: "erc20-increase-allowance";
      selector: typeof ERC20_SELECTORS.increaseAllowance;
      spender: string;
      amount: bigint;
      unlimited: boolean;
    }
  | {
      kind: "erc20-permit";
      selector: typeof ERC20_SELECTORS.permit;
      owner: string;
      spender: string;
      amount: bigint;
      deadline: bigint;
      unlimited: boolean;
    }
  | {
      kind: "erc721-set-approval-for-all";
      selector: typeof ERC20_SELECTORS.setApprovalForAll;
      operator: string;
      approved: boolean;
    }
  | {
      kind: "unknown";
      selector: string;
    };

export function isUnlimitedApprovalAmount(amount: bigint): boolean {
  return amount >= UNLIMITED_APPROVAL_THRESHOLD;
}

function readWord(data: string, wordIndex: number): string | null {
  const body = data.slice(10);
  const start = wordIndex * 64;
  const end = start + 64;
  if (body.length < end) return null;
  const word = body.slice(start, end);
  return /^[a-fA-F0-9]{64}$/.test(word) ? word : null;
}

function decodeStrictAddress(data: string, wordIndex: number): string | null {
  const word = readWord(data, wordIndex);
  if (!word || !/^0{24}/.test(word)) return null;
  return `0x${word.slice(24)}`.toLowerCase();
}

function decodeStrictUint256(data: string, wordIndex: number): bigint | null {
  const word = readWord(data, wordIndex);
  if (!word) return null;
  return BigInt(`0x${word}`);
}

/**
 * Deterministically decode known ERC-20 / approval calldata for institutional
 * policy evaluation. Returns `null` when calldata is malformed or truncated
 * for a known selector so callers fail closed.
 */
export function decodeInstitutionalEvmCalldata(
  data: string | undefined,
): DecodedInstitutionalCalldata | null {
  if (!data || !/^0x(?:[a-fA-F0-9]{2})+$/.test(data) || data.length < 10) {
    return null;
  }
  const selector = data.slice(0, 10).toLowerCase();
  const argHexLength = data.length - 10;

  switch (selector) {
    case ERC20_SELECTORS.transfer: {
      if (argHexLength !== 128) return null;
      const recipient = decodeStrictAddress(data, 0);
      const amount = decodeStrictUint256(data, 1);
      if (!recipient || amount === null) return null;
      return { kind: "erc20-transfer", selector, recipient, amount };
    }
    case ERC20_SELECTORS.approve: {
      if (argHexLength !== 128) return null;
      const spender = decodeStrictAddress(data, 0);
      const amount = decodeStrictUint256(data, 1);
      if (!spender || amount === null) return null;
      return {
        kind: "erc20-approve",
        selector,
        spender,
        amount,
        unlimited: isUnlimitedApprovalAmount(amount),
      };
    }
    case ERC20_SELECTORS.transferFrom: {
      if (argHexLength !== 192) return null;
      const from = decodeStrictAddress(data, 0);
      const recipient = decodeStrictAddress(data, 1);
      const amount = decodeStrictUint256(data, 2);
      if (!from || !recipient || amount === null) return null;
      return { kind: "erc20-transfer-from", selector, from, recipient, amount };
    }
    case ERC20_SELECTORS.increaseAllowance: {
      if (argHexLength !== 128) return null;
      const spender = decodeStrictAddress(data, 0);
      const amount = decodeStrictUint256(data, 1);
      if (!spender || amount === null) return null;
      return {
        kind: "erc20-increase-allowance",
        selector,
        spender,
        amount,
        unlimited: isUnlimitedApprovalAmount(amount),
      };
    }
    case ERC20_SELECTORS.permit: {
      // permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
      if (argHexLength !== 7 * 64) return null;
      const owner = decodeStrictAddress(data, 0);
      const spender = decodeStrictAddress(data, 1);
      const amount = decodeStrictUint256(data, 2);
      const deadline = decodeStrictUint256(data, 3);
      if (!owner || !spender || amount === null || deadline === null) return null;
      return {
        kind: "erc20-permit",
        selector,
        owner,
        spender,
        amount,
        deadline,
        unlimited: isUnlimitedApprovalAmount(amount),
      };
    }
    case ERC20_SELECTORS.setApprovalForAll: {
      if (argHexLength !== 128) return null;
      const operator = decodeStrictAddress(data, 0);
      const flag = decodeStrictUint256(data, 1);
      if (!operator || flag === null || (flag !== 0n && flag !== 1n)) return null;
      return {
        kind: "erc721-set-approval-for-all",
        selector,
        operator,
        approved: flag === 1n,
      };
    }
    default:
      return { kind: "unknown", selector };
  }
}

export interface BuildInstitutionalContractAllowlistInput {
  id?: string;
  contracts: ContractAllowlistConfig["contracts"];
  maxApprovalAmount?: string;
  blockUnlimitedApprovals?: boolean;
}

/**
 * Construct a fail-closed institutional `contract-allowlist` policy rule with
 * unlimited approval blocking enabled by default.
 */
export function buildInstitutionalContractAllowlistRule(
  input: BuildInstitutionalContractAllowlistInput,
): PolicyRule {
  const config: ContractAllowlistConfig = {
    blockUnlimitedApprovals: input.blockUnlimitedApprovals ?? true,
    ...(input.maxApprovalAmount !== undefined
      ? { maxApprovalAmount: input.maxApprovalAmount }
      : {}),
    contracts: input.contracts,
  };
  return {
    id: input.id ?? "institutional-contract-allowlist",
    type: "contract-allowlist",
    enabled: true,
    config: config as unknown as Record<string, unknown>,
  };
}
