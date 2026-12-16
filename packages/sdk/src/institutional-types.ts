/**
 * Institutional custody, governance, and application-principal types for `@stwd/sdk`.
 *
 * Pure TypeScript definitions with zero Node.js runtime dependencies so the SDK
 * stays compatible across browsers, Cloudflare Workers, Bun, and Node.
 */

import type {
  AgentIdentity,
  ExportKeyResult,
  TypedDataDomain,
  TypedDataField,
  UserWalletSignResult,
} from "./types.ts";

// ─── Shared BigInt-safe Serialization Types ──────────────────────────────────

/** Unsigned decimal integer represented either as a decimal string or bigint. */
export type DecimalAmountInput = string | bigint;

// ─── Safe Multisig Orchestrator (/safe) ──────────────────────────────────────

export type SafeSignerKind =
  | "local"
  | "kms"
  | "hsm"
  | "hardware"
  | "passkey"
  | "external-eoa"
  | "contract";

export type SafeSignerCustody = "steward" | "external";

export type SafeSignatureKind = "eip712" | "eth_sign" | "contract";

export type SafeProposalStatus = "pending" | "ready" | "executed" | "cancelled" | "rejected";

export interface SafeSignerSpec {
  address: string;
  custody: SafeSignerCustody;
  signerKind: SafeSignerKind;
  roles?: string[];
  label?: string;
  physicalSignerId?: string;
}

export interface SafeSignerIndependencePolicyConfig {
  minDistinctCustodyKinds?: number;
  minExternalSigners?: number;
  minStewardSigners?: number;
  maxSignersPerPhysicalId?: number;
  requireDistinctPhysicalSigners?: boolean;
  requiredRoles?: string[];
}

export interface SafePolicyConfig {
  allowDelegateCall?: boolean;
  signerIndependence?: SafeSignerIndependencePolicyConfig;
}

export interface SafeAccountRecord {
  id: string;
  tenantId: string;
  chainId: number;
  safeAddress: string;
  version: string;
  threshold: number;
  owners: string[];
  signerRoles: SafeSignerSpec[];
  policyConfig: SafePolicyConfig;
  createdAt: string;
  updatedAt: string;
}

export interface RegisterSafeAccountInput {
  chainId: number;
  safeAddress: string;
  version?: string;
  signerRoles?: SafeSignerSpec[];
  policyConfig?: SafePolicyConfig;
}

export interface SafePreflightResult extends SafeAccountRecord {
  changed: boolean;
}

export interface SafeTransactionRecord {
  to: string;
  value: string;
  data: string;
  operation: 0 | 1;
  safeTxGas: string;
  baseGas: string;
  gasPrice: string;
  gasToken: string;
  refundReceiver: string;
  nonce: string;
}

export interface SafeDecodedTransactionSummary {
  kind: string;
  selector?: string;
  governanceChange?: boolean;
  delegateCall?: boolean;
  details?: Record<string, unknown>;
}

export interface SafeProposalSignatureRecord {
  owner: string;
  kind: SafeSignatureKind;
  source: SafeSignerCustody;
  signerKind: SafeSignerKind;
  physicalSignerId?: string;
  addedAt: string;
}

export interface SafeProposalTypedData {
  domain: TypedDataDomain;
  types: Record<string, TypedDataField[]>;
  primaryType: string;
  message: Record<string, unknown>;
}

export interface SafeProposalRecord {
  id: string;
  safeAccountId: string;
  safeTxHash: string;
  status: SafeProposalStatus;
  requiredThreshold: number;
  transaction: SafeTransactionRecord;
  decodedSummary: SafeDecodedTransactionSummary | Record<string, unknown> | null;
  signatures: SafeProposalSignatureRecord[];
  proposedBy: string;
  executionTxHash: string | null;
  typedData?: SafeProposalTypedData;
  createdAt: string;
  updatedAt: string;
}

export interface CreateSafeProposalInput {
  to: string;
  value?: DecimalAmountInput;
  data?: string;
  operation?: 0 | 1;
  safeTxGas?: DecimalAmountInput;
  baseGas?: DecimalAmountInput;
  gasPrice?: DecimalAmountInput;
  gasToken?: string;
  refundReceiver?: string;
  nonce: DecimalAmountInput | number;
}

export interface SubmitSafeSignatureInput {
  owner: string;
  kind: SafeSignatureKind;
  signature: string;
  source: SafeSignerCustody;
  signerKind: SafeSignerKind;
  physicalSignerId?: string;
}

/**
 * One signer-independence violation reported when a Safe proposal is not ready.
 * Mirrors the server's signer-independence violation object.
 */
export interface SafeReadinessViolation {
  /**
   * Machine-readable violation code. Known codes: `invalid_config`, `role_conflict`,
   * `duplicate_physical_signer`, `steward_can_satisfy_threshold`,
   * `insufficient_external_owners`, `insufficient_external_signatures`,
   * `unknown_approver`, `proposer_self_approval`. Treat unknown codes as violations too.
   */
  code: string;
  /** Human-readable description of the violation. */
  message: string;
  /** Signer addresses involved in the violation, when the server can name them. */
  subjects?: string[];
}

export interface SafeProposalReadiness {
  ready: boolean;
  reason?: string;
  violations?: SafeReadinessViolation[];
}

export interface SubmitSafeSignatureResult extends SafeProposalRecord {
  readiness: SafeProposalReadiness;
}

export interface RecheckSafeReadinessResult extends SafeProposalRecord {
  readiness: SafeProposalReadiness;
}

export interface ExecuteSafeProposalInput {
  /** Optional caller-supplied idempotency key for execution payload generation. */
  idempotencyKey?: string;
}

export interface SafeExecutionPayloadResult {
  chainId: number;
  to: string;
  value: string;
  data: string;
  safeTxHash: string;
  signatures: string;
  signers: string[];
}

export interface ListSafeProposalsOptions {
  status?: SafeProposalStatus;
}

// ─── Protected Signers (/agents/protected & /vault/:agentId/approve/:txId) ──

export type ProtectedSignerReviewDigestPolicy = "required" | "server-canonical";

export interface ProtectedSignerConfig {
  version?: number;
  pinnedAdminByChain: Record<string, string>;
  officerUserIds: string[];
  requiredApprovals: number;
  reviewDigestPolicy?: ProtectedSignerReviewDigestPolicy;
}

export interface CreateProtectedAgentInput {
  id?: string;
  name: string;
  platformId?: string;
  /** Either provide nested `protectedConfig` or top-level protected signer fields, not both. */
  protectedConfig?: ProtectedSignerConfig;
  version?: number;
  pinnedAdminByChain?: Record<string, string>;
  officerUserIds?: string[];
  requiredApprovals?: number;
  reviewDigestPolicy?: ProtectedSignerReviewDigestPolicy;
}

export interface ProtectedAgentRecord extends AgentIdentity {
  isProtected: true;
  protectedConfig: ProtectedSignerConfig;
}

export interface ApproveWithAttestationInput {
  reviewDigest: string;
  manifestDigest?: string;
  approvalReason?: string;
  comment?: string;
}

export interface ProtectedOfficerApprovalRecord {
  userId: string;
  approvedAt: string;
  reviewDigest: string;
}

export interface ProtectedApprovalResult {
  txId: string;
  status?: string;
  txHash?: string;
  signedTx?: string;
  reviewDigest?: string;
  requiredApprovals?: number;
  approvalsRecorded?: number;
  officerApprovals?: ProtectedOfficerApprovalRecord[];
}

export interface RejectProtectedApprovalInput {
  reason?: string;
  reviewDigest?: string;
}

export interface RejectProtectedApprovalResult {
  txId: string;
  status: string;
}

// ─── Application Principals & Proposals (/application-principals, /application)

export type ApplicationPrincipalStatus = "active" | "revoked";

export type ApplicationProposalStatus = "pending" | "approved" | "rejected" | "executed" | "failed";

export interface CreateApplicationPrincipalInput {
  name: string;
  allowedAgentIds: string[];
  allowedChainIds: number[];
}

export interface ApplicationPrincipalRecord {
  id: string;
  tenantId: string;
  name: string;
  allowedAgentIds: string[];
  allowedChainIds: number[];
  status: ApplicationPrincipalStatus;
  createdBy: string;
  createdAt: string;
  revokedAt: string | null;
}

export interface ApplicationPrincipalWithKey {
  principal: ApplicationPrincipalRecord;
  /** One-time `apk_` credential returned only at creation time. */
  apiKey: string;
}

export interface CreateApplicationProposalInput {
  agentId: string;
  chainId: number;
  to: string;
  value: DecimalAmountInput;
  data?: string;
  idempotencyKey?: string;
}

export interface ApplicationProposalRecord {
  id: string;
  tenantId: string;
  principalId: string;
  agentId: string;
  chainId: number;
  to: string;
  value: string;
  data: string | null;
  idempotencyKey: string;
  proposalDigest: string;
  status: ApplicationProposalStatus;
  txId: string | null;
  txHash: string | null;
  approvedBy: string | null;
  approvedAt: string | null;
  rejectedBy: string | null;
  rejectedAt: string | null;
  rejectionReason: string | null;
  executedBy: string | null;
  executedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface SubmitApplicationProposalResult {
  proposal: ApplicationProposalRecord;
  idempotentReplay: boolean;
}

export interface ListApplicationProposalsOptions {
  status?: ApplicationProposalStatus;
  principalId?: string;
  limit?: number;
}

export interface ExecuteApplicationProposalInput {
  broadcast?: boolean;
  proposalDigest?: string;
}

export interface ExecuteApplicationProposalResult {
  proposal: ApplicationProposalRecord;
  txId?: string;
  txHash?: string | null;
  signedTx?: string;
}

// ─── Institutional Hosted Wallets & Digest-Bound WebAuthn Step-Up ───────────

export type WalletTier = "standard" | "institutional" | "non-exportable";

export type WalletExportPolicy = "allow" | "deny" | "audited-step-up";

export type StepUpActionKind =
  | "sign_transaction"
  | "wallet_export"
  | "recovery_change"
  | "transfer";

export interface StepUpChallengeRequest {
  action: StepUpActionKind;
  walletIndex?: number;
  chainId?: number;
  target?: string;
  asset?: string;
  amount?: DecimalAmountInput;
  data?: string;
  dataHash?: string;
  nonce?: string;
}

export interface StepUpAllowCredential {
  id: string;
  type: "public-key";
  transports?: string[];
}

export interface StepUpChallengeResponse {
  challengeId: string;
  challenge: string;
  actionDigest: string;
  rpId: string;
  timeout: number;
  userVerification: "required";
  allowCredentials: StepUpAllowCredential[];
  expiresAt: string;
}

export interface StepUpVerifyRequest {
  challengeId: string;
  response: {
    id: string;
    rawId?: string;
    type?: string;
    response: Record<string, unknown>;
    clientExtensionResults?: Record<string, unknown>;
    authenticatorAttachment?: string;
    [key: string]: unknown;
  };
}

export interface StepUpVerifyResponse {
  stepUpToken: string;
  actionDigest: string;
  expiresAt: string;
}

export interface HostedWalletSignInput {
  to: string;
  value: DecimalAmountInput;
  data?: string;
  chainId?: number;
  broadcast?: boolean;
  walletIndex?: number;
  /** Caller-supplied action reference for idempotent lookup and reconciliation. */
  executionRef?: string;
  /** Single-use digest-bound WebAuthn step-up token (sent via X-Steward-Step-Up-Token). */
  stepUpToken?: string;
  maxFeePerGas?: DecimalAmountInput;
  maxPriorityFeePerGas?: DecimalAmountInput;
  txType?: "legacy" | "eip1559";
}

export interface HostedWalletSignOptions {
  idempotencyKey?: string;
}

export interface HostedWalletExportInput {
  walletIndex?: number;
  /** Required when tenant walletExportPolicy is `audited-step-up`. */
  stepUpToken?: string;
}

export type HostedWalletSignResult = UserWalletSignResult;
export type HostedWalletExportResult = ExportKeyResult;

// ─── Governed External Custody v2 Signing Inputs ────────────────────────────

export interface SignTypedDataWithCustodyInput {
  domain: TypedDataDomain;
  types: Record<string, TypedDataField[]>;
  primaryType: string;
  /** EIP-712 structured message payload. Mapped to `value` on the wire when `value` is omitted. */
  message?: Record<string, unknown>;
  /** Alias for `message` matching Steward's `/vault/:agentId/sign-typed-data` wire field. */
  value?: Record<string, unknown>;
  chainId?: number;
  executionRef?: string;
}

export interface SignMessageWithCustodyInput {
  message: string;
  executionRef?: string;
}
