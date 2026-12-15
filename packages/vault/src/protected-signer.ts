/**
 * Protected signer core invariants.
 *
 * A protected signer is an approval-gated agent wallet whose governance posture
 * is pinned at creation time:
 *
 *   - `pinnedAdminByChain`: for every chain the signer may act on, the single
 *     admin contract (for example a Safe) it is allowed to call.
 *   - `officerUserIds`: the human officers eligible to approve its requests.
 *   - `requiredApprovals`: M in an M-of-N distinct-officer threshold.
 *   - `reviewDigestPolicy`: every officer vote must carry the review digest of
 *     the exact call it approves.
 *
 * Every helper in this module is pure and fails closed: malformed input never
 * produces a permissive answer. The API layer persists state and maps the
 * `ProtectedSignerError` codes onto HTTP responses.
 */
import { createHash } from "node:crypto";
import { canonicalJsonStringify } from "@stwd/shared";

export const PROTECTED_SIGNER_CONFIG_VERSION = 1 as const;

export interface ProtectedSignerConfig {
  version: typeof PROTECTED_SIGNER_CONFIG_VERSION;
  /** Decimal chain id string -> checksummed or lowercase 0x EVM address. */
  pinnedAdminByChain: Record<string, string>;
  officerUserIds: string[];
  requiredApprovals: number;
  reviewDigestPolicy: "required";
}

export interface ProtectedOfficerApproval {
  userId: string;
  approvedAt: string;
  reviewDigest: string;
}

export type ProtectedSignerErrorCode =
  | "PROTECTED_CONFIG_INVALID"
  | "PROTECTED_CHAIN_UNPINNED"
  | "PROTECTED_ADMIN_MISMATCH"
  | "OFFICER_NOT_ELIGIBLE"
  | "OFFICER_SELF_APPROVAL_FORBIDDEN"
  | "OFFICER_DUPLICATE_APPROVAL"
  | "REVIEW_DIGEST_MISMATCH"
  | "PROTECTED_MUTATION_FORBIDDEN";

export class ProtectedSignerError extends Error {
  readonly code: ProtectedSignerErrorCode;

  constructor(code: ProtectedSignerErrorCode, message: string) {
    super(message);
    this.name = "ProtectedSignerError";
    this.code = code;
  }
}

export type ProtectedSignerResult<T> =
  | ({ ok: true } & T)
  | { ok: false; code: ProtectedSignerErrorCode; error: string };

const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const ZERO_ADDRESS = `0x${"0".repeat(40)}`;
const CHAIN_ID_RE = /^[1-9][0-9]{0,15}$/;
const REVIEW_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const MAX_OFFICERS = 64;
const MAX_PINNED_CHAINS = 64;
const MAX_OFFICER_ID_LENGTH = 255;
const CONFIG_KEYS = new Set([
  "version",
  "pinnedAdminByChain",
  "officerUserIds",
  "requiredApprovals",
  "reviewDigestPolicy",
]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function fail(
  code: ProtectedSignerErrorCode,
  error: string,
): { ok: false; code: typeof code; error: string } {
  return { ok: false, code, error };
}

export function isValidProtectedAdminAddress(value: unknown): value is string {
  return (
    typeof value === "string" && EVM_ADDRESS_RE.test(value) && value.toLowerCase() !== ZERO_ADDRESS
  );
}

function isValidOfficerId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= MAX_OFFICER_ID_LENGTH &&
    value.trim() === value &&
    !/[\u0000-\u001f\u007f]/.test(value)
  );
}

/**
 * Strict validator. Returns a normalized copy (admin addresses lowercased,
 * officer list in input order) or a fail-closed error. Unknown keys, duplicate
 * officers, the zero address, and thresholds outside `1..officers` are refused.
 * `version` and `reviewDigestPolicy` default to their only legal values when
 * omitted, and are rejected if present with any other value.
 */
export function validateProtectedSignerConfig(
  input: unknown,
): ProtectedSignerResult<{ config: ProtectedSignerConfig }> {
  if (!isPlainRecord(input)) {
    return fail("PROTECTED_CONFIG_INVALID", "protectedConfig must be an object");
  }
  for (const key of Object.keys(input)) {
    if (!CONFIG_KEYS.has(key)) {
      return fail("PROTECTED_CONFIG_INVALID", `protectedConfig has unknown field '${key}'`);
    }
  }
  if (input.version !== undefined && input.version !== PROTECTED_SIGNER_CONFIG_VERSION) {
    return fail("PROTECTED_CONFIG_INVALID", "protectedConfig.version must be 1");
  }
  if (input.reviewDigestPolicy !== undefined && input.reviewDigestPolicy !== "required") {
    return fail(
      "PROTECTED_CONFIG_INVALID",
      "protectedConfig.reviewDigestPolicy must be 'required'",
    );
  }

  const pinned = input.pinnedAdminByChain;
  if (!isPlainRecord(pinned)) {
    return fail("PROTECTED_CONFIG_INVALID", "pinnedAdminByChain must be an object");
  }
  const chainIds = Object.keys(pinned);
  if (chainIds.length === 0) {
    return fail("PROTECTED_CONFIG_INVALID", "pinnedAdminByChain must pin at least one chain");
  }
  if (chainIds.length > MAX_PINNED_CHAINS) {
    return fail(
      "PROTECTED_CONFIG_INVALID",
      `pinnedAdminByChain may pin at most ${MAX_PINNED_CHAINS} chains`,
    );
  }
  const pinnedAdminByChain: Record<string, string> = {};
  for (const chainId of chainIds.sort((a, b) => Number(a) - Number(b))) {
    if (!CHAIN_ID_RE.test(chainId) || !Number.isSafeInteger(Number(chainId))) {
      return fail(
        "PROTECTED_CONFIG_INVALID",
        `pinnedAdminByChain key '${chainId}' must be a positive decimal chain id`,
      );
    }
    const admin = pinned[chainId];
    if (!isValidProtectedAdminAddress(admin)) {
      return fail(
        "PROTECTED_CONFIG_INVALID",
        `pinnedAdminByChain['${chainId}'] must be a non-zero 0x-prefixed 20-byte address`,
      );
    }
    pinnedAdminByChain[chainId] = admin.toLowerCase();
  }

  const officers = input.officerUserIds;
  if (!Array.isArray(officers) || officers.length === 0) {
    return fail("PROTECTED_CONFIG_INVALID", "officerUserIds must be a non-empty array");
  }
  if (officers.length > MAX_OFFICERS) {
    return fail("PROTECTED_CONFIG_INVALID", `officerUserIds may list at most ${MAX_OFFICERS}`);
  }
  const seen = new Set<string>();
  for (const officer of officers) {
    if (!isValidOfficerId(officer)) {
      return fail("PROTECTED_CONFIG_INVALID", "officerUserIds entries must be non-empty strings");
    }
    if (seen.has(officer)) {
      return fail("PROTECTED_CONFIG_INVALID", `officerUserIds contains duplicate '${officer}'`);
    }
    seen.add(officer);
  }

  const required = input.requiredApprovals;
  if (typeof required !== "number" || !Number.isSafeInteger(required) || required < 1) {
    return fail("PROTECTED_CONFIG_INVALID", "requiredApprovals must be an integer >= 1");
  }
  if (required > seen.size) {
    return fail(
      "PROTECTED_CONFIG_INVALID",
      "requiredApprovals cannot exceed the number of eligible officers",
    );
  }

  return {
    ok: true,
    config: {
      version: PROTECTED_SIGNER_CONFIG_VERSION,
      pinnedAdminByChain,
      officerUserIds: [...seen],
      requiredApprovals: required,
      reviewDigestPolicy: "required",
    },
  };
}

/**
 * Throws unless `candidateAdmin` is the pinned admin for `chainId`.
 * Address comparison is case-insensitive.
 */
export function assertPinnedAdminForChain(
  config: ProtectedSignerConfig,
  chainId: number | string,
  candidateAdmin: string,
): void {
  const key = typeof chainId === "number" ? String(chainId) : chainId;
  if (!CHAIN_ID_RE.test(key) || !Object.hasOwn(config.pinnedAdminByChain, key)) {
    throw new ProtectedSignerError(
      "PROTECTED_CHAIN_UNPINNED",
      `Chain ${key} has no pinned admin for this protected signer`,
    );
  }
  const pinned = config.pinnedAdminByChain[key];
  if (
    typeof pinned !== "string" ||
    typeof candidateAdmin !== "string" ||
    !EVM_ADDRESS_RE.test(candidateAdmin) ||
    pinned.toLowerCase() !== candidateAdmin.toLowerCase()
  ) {
    throw new ProtectedSignerError(
      "PROTECTED_ADMIN_MISMATCH",
      `Target does not match the pinned admin for chain ${key}`,
    );
  }
}

export interface ProtectedReviewDigestInput {
  tenantId: string;
  agentId: string;
  chainId: number;
  to: string;
  value: string;
  data: string;
}

/**
 * Deterministic `sha256:<hex>` digest over the exact call an officer reviews.
 * Addresses and calldata hex are lowercased; empty calldata normalizes to `0x`.
 */
export function computeProtectedReviewDigest(tx: ProtectedReviewDigestInput): string {
  if (!tx.tenantId || !tx.agentId) {
    throw new ProtectedSignerError("PROTECTED_CONFIG_INVALID", "tenantId and agentId are required");
  }
  if (!Number.isSafeInteger(tx.chainId) || tx.chainId <= 0) {
    throw new ProtectedSignerError(
      "PROTECTED_CONFIG_INVALID",
      "chainId must be a positive integer",
    );
  }
  if (typeof tx.to !== "string" || !EVM_ADDRESS_RE.test(tx.to)) {
    throw new ProtectedSignerError("PROTECTED_CONFIG_INVALID", "to must be a 0x address");
  }
  if (typeof tx.value !== "string" || !/^\d+$/.test(tx.value)) {
    throw new ProtectedSignerError("PROTECTED_CONFIG_INVALID", "value must be a decimal string");
  }
  const data = tx.data === "" ? "0x" : tx.data;
  if (typeof data !== "string" || !/^0x([0-9a-fA-F]{2})*$/.test(data)) {
    throw new ProtectedSignerError("PROTECTED_CONFIG_INVALID", "data must be 0x hex");
  }
  const canonical = canonicalJsonStringify({
    domain: "steward.protected-signer.review.v1",
    tenantId: tx.tenantId,
    agentId: tx.agentId,
    chainId: tx.chainId,
    to: tx.to.toLowerCase(),
    value: BigInt(tx.value).toString(),
    data: data.toLowerCase(),
  });
  return `sha256:${createHash("sha256").update(canonical).digest("hex")}`;
}

export function isWellFormedReviewDigest(value: unknown): value is string {
  return typeof value === "string" && REVIEW_DIGEST_RE.test(value);
}

export interface OfficerApprovalStepInput {
  config: ProtectedSignerConfig;
  /** Human user that proposed the request, when the requester was a user. */
  proposerUserId?: string | null;
  existingApprovals: readonly ProtectedOfficerApproval[];
  approverUserId: string | null | undefined;
  suppliedReviewDigest: unknown;
  expectedReviewDigest: string | null | undefined;
  now?: Date;
}

export type OfficerApprovalStepResult =
  | {
      ok: true;
      approvals: ProtectedOfficerApproval[];
      satisfied: boolean;
      remaining: number;
    }
  | { ok: false; code: ProtectedSignerErrorCode; error: string };

/**
 * Counts approvals that still bind: eligible officer, matching digest, first
 * vote per officer only. Stale votes (officer removed, digest changed) never
 * count toward the threshold.
 */
export function countBindingOfficerApprovals(
  config: ProtectedSignerConfig,
  approvals: readonly ProtectedOfficerApproval[],
  expectedReviewDigest: string,
  proposerUserId?: string | null,
): number {
  const eligible = new Set(config.officerUserIds);
  const counted = new Set<string>();
  for (const approval of approvals) {
    if (
      approval &&
      typeof approval.userId === "string" &&
      eligible.has(approval.userId) &&
      approval.userId !== proposerUserId &&
      approval.reviewDigest === expectedReviewDigest
    ) {
      counted.add(approval.userId);
    }
  }
  return counted.size;
}

/**
 * One officer vote. Fails closed on an ineligible officer, a self-approval by
 * the proposer, a duplicate vote, or a missing/mismatched review digest. On
 * success returns the new approval list and whether the M-of-N threshold is met.
 */
export function evaluateOfficerApprovalStep(
  input: OfficerApprovalStepInput,
): OfficerApprovalStepResult {
  const { config, existingApprovals, approverUserId, proposerUserId } = input;
  if (!isWellFormedReviewDigest(input.expectedReviewDigest)) {
    return fail(
      "REVIEW_DIGEST_MISMATCH",
      "Approval has no bound review digest; resubmit the request",
    );
  }
  if (typeof approverUserId !== "string" || !config.officerUserIds.includes(approverUserId)) {
    return fail("OFFICER_NOT_ELIGIBLE", "Approver is not an eligible officer for this signer");
  }
  if (proposerUserId && approverUserId === proposerUserId) {
    return fail("OFFICER_SELF_APPROVAL_FORBIDDEN", "The proposer of a request cannot approve it");
  }
  if (existingApprovals.some((approval) => approval?.userId === approverUserId)) {
    return fail("OFFICER_DUPLICATE_APPROVAL", "This officer has already approved the request");
  }
  if (
    !isWellFormedReviewDigest(input.suppliedReviewDigest) ||
    input.suppliedReviewDigest !== input.expectedReviewDigest
  ) {
    return fail(
      "REVIEW_DIGEST_MISMATCH",
      "Supplied review digest does not match the pending request",
    );
  }

  const approvals: ProtectedOfficerApproval[] = [
    ...existingApprovals.map((approval) => ({ ...approval })),
    {
      userId: approverUserId,
      approvedAt: (input.now ?? new Date()).toISOString(),
      reviewDigest: input.expectedReviewDigest,
    },
  ];
  const count = countBindingOfficerApprovals(
    config,
    approvals,
    input.expectedReviewDigest,
    proposerUserId,
  );
  const remaining = Math.max(0, config.requiredApprovals - count);
  return { ok: true, approvals, satisfied: remaining === 0, remaining };
}

export interface ProtectedMutationInput {
  current: { isProtected: boolean; protectedConfig: ProtectedSignerConfig | null };
  next: { isProtected: boolean; protectedConfig: unknown };
}

/**
 * Governs changes to a protected signer's posture. The only permitted
 * mutations are tightening ones:
 *
 *   - pinning an additional chain (existing pins are immutable),
 *   - raising `requiredApprovals` (still bounded by the officer count).
 *
 * Stripping `isProtected`, lowering the threshold, removing or repointing a
 * pinned admin, changing the officer set, or downgrading any policy field is
 * refused. An unprotected agent may become protected with a valid config.
 */
export function isProtectedMutationAllowed(
  input: ProtectedMutationInput,
): ProtectedSignerResult<{ config: ProtectedSignerConfig | null }> {
  const { current, next } = input;
  if (!current.isProtected) {
    if (!next.isProtected) return { ok: true, config: null };
    const validated = validateProtectedSignerConfig(next.protectedConfig);
    return validated.ok ? { ok: true, config: validated.config } : validated;
  }
  if (next.isProtected !== true) {
    return fail("PROTECTED_MUTATION_FORBIDDEN", "Protection cannot be removed from a signer");
  }
  const currentValidated = validateProtectedSignerConfig(current.protectedConfig);
  if (!currentValidated.ok) {
    return fail(
      "PROTECTED_MUTATION_FORBIDDEN",
      "Stored protected config is invalid; mutation refused",
    );
  }
  const validated = validateProtectedSignerConfig(next.protectedConfig);
  if (!validated.ok) return validated;
  const before = currentValidated.config;
  const after = validated.config;

  if (after.reviewDigestPolicy !== before.reviewDigestPolicy) {
    return fail("PROTECTED_MUTATION_FORBIDDEN", "reviewDigestPolicy cannot be downgraded");
  }
  if (after.requiredApprovals < before.requiredApprovals) {
    return fail("PROTECTED_MUTATION_FORBIDDEN", "requiredApprovals cannot be lowered");
  }
  for (const [chainId, admin] of Object.entries(before.pinnedAdminByChain)) {
    if (!Object.hasOwn(after.pinnedAdminByChain, chainId)) {
      return fail(
        "PROTECTED_MUTATION_FORBIDDEN",
        `Pinned admin for chain ${chainId} cannot be removed`,
      );
    }
    if (after.pinnedAdminByChain[chainId] !== admin) {
      return fail(
        "PROTECTED_MUTATION_FORBIDDEN",
        `Pinned admin for chain ${chainId} cannot be changed`,
      );
    }
  }
  const beforeOfficers = [...before.officerUserIds].sort();
  const afterOfficers = [...after.officerUserIds].sort();
  if (
    beforeOfficers.length !== afterOfficers.length ||
    beforeOfficers.some((officer, index) => officer !== afterOfficers[index])
  ) {
    return fail(
      "PROTECTED_MUTATION_FORBIDDEN",
      "The officer set of a protected signer cannot be changed through this path",
    );
  }
  return { ok: true, config: after };
}

/** Parses a persisted `officer_approvals` value, dropping malformed entries. */
export function parseProtectedOfficerApprovals(value: unknown): ProtectedOfficerApproval[] {
  if (!Array.isArray(value)) return [];
  const out: ProtectedOfficerApproval[] = [];
  for (const entry of value) {
    if (
      isPlainRecord(entry) &&
      typeof entry.userId === "string" &&
      typeof entry.approvedAt === "string" &&
      typeof entry.reviewDigest === "string"
    ) {
      out.push({
        userId: entry.userId,
        approvedAt: entry.approvedAt,
        reviewDigest: entry.reviewDigest,
      });
    }
  }
  return out;
}
