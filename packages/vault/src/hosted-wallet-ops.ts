import type { getDb } from "@stwd/db";
import { type Address, getAddress, type Hex, isAddress } from "viem";
import { EvmNonceAttemptBoundError, reconcileLegacyEvmNonce } from "./evm-nonce-manager";

export interface HostedWalletRpcClient {
  getTransactionCount(args: { address: Address; blockTag: "latest" | "pending" }): Promise<number>;
  getTransactionReceipt?(args: { hash: Hex }): Promise<{
    transactionHash: Hex;
    blockNumber: bigint;
    status: "success" | "reverted";
  } | null>;
  getTransaction?(args: { hash: Hex }): Promise<{
    hash: Hex;
    nonce: number;
    from: Address;
    blockNumber: bigint | null;
  } | null>;
}

export type NonceReconciliationState =
  | "confirmed"
  | "pending"
  | "replaced"
  | "dropped"
  | "attempt_bound";

export interface ReconcileHostedWalletNonceInput {
  tenantId: string;
  walletAddress: Address;
  chainId: number;
  nonce: number;
  /** Optional pre-broadcast checkpointed txHash (e.g. from ExternalBroadcastOutcomeUnknownError). */
  txHash?: Hex;
  client: HostedWalletRpcClient;
  db?: Pick<ReturnType<typeof getDb>, "transaction" | "select">;
}

export interface ReconcileHostedWalletNonceResult {
  state: NonceReconciliationState;
  nonce: number;
  latestNonce: number;
  pendingNonce: number;
  txHash?: Hex;
  blockNumber?: bigint;
  receiptStatus?: "success" | "reverted";
  canReclaimOrReplace: boolean;
}

/**
 * Reconcile an in-flight or ambiguous-broadcast EVM nonce against live chain
 * state (`latest` nonce, `pending` nonce, and optional checkpointed txHash).
 *
 * Updates the durable EVM nonce tracker deterministically so callers never
 * blindly allocate a duplicate nonce or double-spend after an uncertain
 * broadcast outcome.
 */
export async function reconcileHostedWalletNonce(
  input: ReconcileHostedWalletNonceInput,
): Promise<ReconcileHostedWalletNonceResult> {
  if (!Number.isSafeInteger(input.nonce) || input.nonce < 0) {
    throw new Error("nonce must be a non-negative safe integer");
  }
  const walletAddress = getAddress(input.walletAddress);

  async function attemptBound(operation: "confirm" | "drop" | "inspect") {
    try {
      await reconcileLegacyEvmNonce({ ...input, walletAddress }, operation);
      return false;
    } catch (error) {
      if (error instanceof EvmNonceAttemptBoundError) return true;
      throw error;
    }
  }

  if (input.txHash && input.client.getTransactionReceipt) {
    const receipt = await input.client.getTransactionReceipt({ hash: input.txHash });
    if (receipt) {
      const bound = await attemptBound("confirm");
      const [latestNonce, pendingNonce] = await Promise.all([
        input.client.getTransactionCount({ address: walletAddress, blockTag: "latest" }),
        input.client.getTransactionCount({ address: walletAddress, blockTag: "pending" }),
      ]);
      return {
        state: bound ? "attempt_bound" : "confirmed",
        nonce: input.nonce,
        latestNonce,
        pendingNonce,
        txHash: receipt.transactionHash,
        blockNumber: receipt.blockNumber,
        receiptStatus: receipt.status,
        canReclaimOrReplace: false,
      };
    }
  }

  const [latestNonce, pendingNonce] = await Promise.all([
    input.client.getTransactionCount({ address: walletAddress, blockTag: "latest" }),
    input.client.getTransactionCount({ address: walletAddress, blockTag: "pending" }),
  ]);
  if (
    !Number.isSafeInteger(latestNonce) ||
    latestNonce < 0 ||
    !Number.isSafeInteger(pendingNonce) ||
    pendingNonce < 0
  ) {
    throw new Error("RPC returned an invalid transaction count");
  }

  if (latestNonce > input.nonce) {
    const bound = await attemptBound("confirm");
    return {
      state: bound ? "attempt_bound" : input.txHash ? "replaced" : "confirmed",
      nonce: input.nonce,
      latestNonce,
      pendingNonce,
      ...(input.txHash ? { txHash: input.txHash } : {}),
      canReclaimOrReplace: false,
    };
  }

  if (input.txHash && input.client.getTransaction) {
    const tx = await input.client.getTransaction({ hash: input.txHash });
    if (tx) {
      if (tx.from.toLowerCase() !== walletAddress.toLowerCase() || tx.nonce !== input.nonce) {
        throw new Error("Checkpointed transaction does not match wallet address and nonce");
      }
      if (tx.blockNumber !== null) {
        const bound = await attemptBound("confirm");
        return {
          state: bound ? "attempt_bound" : "confirmed",
          nonce: input.nonce,
          latestNonce,
          pendingNonce,
          txHash: tx.hash,
          blockNumber: tx.blockNumber,
          canReclaimOrReplace: false,
        };
      }
      const bound = await attemptBound("inspect");
      return {
        state: bound ? "attempt_bound" : "pending",
        nonce: input.nonce,
        latestNonce,
        pendingNonce,
        txHash: tx.hash,
        canReclaimOrReplace: !bound,
      };
    }
  }

  if (pendingNonce > input.nonce) {
    const bound = await attemptBound("inspect");
    return {
      state: bound ? "attempt_bound" : "pending",
      nonce: input.nonce,
      latestNonce,
      pendingNonce,
      ...(input.txHash ? { txHash: input.txHash } : {}),
      canReclaimOrReplace: !bound,
    };
  }

  const bound = await attemptBound("drop");
  return {
    state: bound ? "attempt_bound" : "dropped",
    nonce: input.nonce,
    latestNonce,
    pendingNonce,
    ...(input.txHash ? { txHash: input.txHash } : {}),
    canReclaimOrReplace: !bound,
  };
}

/** Minimum EIP-1559 / legacy RBF fee bump in basis points (12.5% = 1250 bps). */
export const MIN_RBF_FEE_BUMP_BPS = 1250n;

export interface SafeRbfReplacementInput {
  mode: "speed-up" | "cancel";
  reconciliationState: NonceReconciliationState;
  chainId: number;
  sender: Address;
  nonce: number;
  originalTo: Address;
  originalValue: bigint;
  originalData?: Hex;
  originalMaxFeePerGas: bigint;
  originalMaxPriorityFeePerGas: bigint;
  /** Optional explicit bump in basis points (defaults to 1500 = +15%, must be >= 1250). */
  feeBumpBps?: bigint;
  /** Hard policy ceiling on replacement maxFeePerGas (required, fails closed if exceeded). */
  maxFeePerGasCap: bigint;
}

export interface SafeRbfReplacementTx {
  mode: "speed-up" | "cancel";
  chainId: number;
  nonce: number;
  to: Address;
  value: bigint;
  data: Hex;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}

function bumpFee(original: bigint, bumpBps: bigint): bigint {
  // Ceiling division so small fees still advance by at least +1 wei.
  const numerator = original * (10_000n + bumpBps) + 9_999n;
  const bumped = numerator / 10_000n;
  return bumped > original ? bumped : original + 1n;
}

/**
 * Construct a policy-bounded same-nonce RBF replacement ("speed-up") or
 * zero-value self-transfer ("cancel") transaction for a stuck hosted-wallet
 * transaction. Fails closed if the nonce is already confirmed, replaced, attempt-bound or if
 * the required fee bump exceeds `maxFeePerGasCap`.
 */
export function buildSafeRbfReplacement(input: SafeRbfReplacementInput): SafeRbfReplacementTx {
  if (input.reconciliationState !== "pending" && input.reconciliationState !== "dropped") {
    throw new Error(
      `Cannot build RBF replacement for nonce ${input.nonce}: state is already ${input.reconciliationState}`,
    );
  }
  if (!Number.isSafeInteger(input.chainId) || input.chainId <= 0) {
    throw new Error("chainId must be a positive safe integer");
  }
  if (!Number.isSafeInteger(input.nonce) || input.nonce < 0) {
    throw new Error("nonce must be a non-negative safe integer");
  }
  if (
    !isAddress(input.sender, { strict: false }) ||
    !isAddress(input.originalTo, { strict: false })
  ) {
    throw new Error("sender and originalTo must be valid EVM addresses");
  }
  if (input.originalValue < 0n) {
    throw new Error("originalValue must be non-negative");
  }
  if (input.originalMaxFeePerGas <= 0n || input.originalMaxPriorityFeePerGas < 0n) {
    throw new Error("original fee parameters must be valid positive gas prices");
  }
  if (input.originalMaxPriorityFeePerGas > input.originalMaxFeePerGas) {
    throw new Error("originalMaxPriorityFeePerGas cannot exceed originalMaxFeePerGas");
  }
  if (input.maxFeePerGasCap <= 0n) {
    throw new Error("maxFeePerGasCap must be positive");
  }

  const bumpBps = input.feeBumpBps ?? 1500n;
  if (bumpBps < MIN_RBF_FEE_BUMP_BPS) {
    throw new Error(
      `feeBumpBps (${bumpBps}) is below the minimum safe RBF threshold (${MIN_RBF_FEE_BUMP_BPS} bps = 12.5%)`,
    );
  }

  const maxFeePerGas = bumpFee(input.originalMaxFeePerGas, bumpBps);
  const rawPriority =
    input.originalMaxPriorityFeePerGas === 0n
      ? 1n
      : bumpFee(input.originalMaxPriorityFeePerGas, bumpBps);
  const maxPriorityFeePerGas = rawPriority > maxFeePerGas ? maxFeePerGas : rawPriority;

  if (maxFeePerGas > input.maxFeePerGasCap) {
    throw new Error(
      `Replacement maxFeePerGas (${maxFeePerGas}) exceeds policy maxFeePerGasCap (${input.maxFeePerGasCap})`,
    );
  }

  const sender = getAddress(input.sender);
  if (input.mode === "cancel") {
    return {
      mode: "cancel",
      chainId: input.chainId,
      nonce: input.nonce,
      to: sender,
      value: 0n,
      data: "0x",
      maxFeePerGas,
      maxPriorityFeePerGas,
    };
  }

  return {
    mode: "speed-up",
    chainId: input.chainId,
    nonce: input.nonce,
    to: getAddress(input.originalTo),
    value: input.originalValue,
    data: input.originalData ?? "0x",
    maxFeePerGas,
    maxPriorityFeePerGas,
  };
}
