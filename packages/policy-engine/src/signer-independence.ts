/**
 * Signer independence policy for institutional multisig role maps.
 *
 * A Safe (or any threshold signer set) is only as independent as the people
 * and devices behind its keys. This evaluator enforces three invariants over a
 * role map and, optionally, over the concrete set of signatures collected for
 * one proposal:
 *
 *   1. `disjointRoles`: for each listed pair of roles, no signer (by address
 *      or by physical signer id) may hold both roles, e.g. a minter must not
 *      also be a burner or pauser, a proposer must not also approve.
 *   2. `requireDistinctPhysicalSigners`: two owner addresses that resolve to
 *      the same physical signer (same person/device) are rejected, both in the
 *      configured owner set and inside a collected quorum.
 *   3. `minExternalSigners`: at least K non-Steward (hardware, passkey,
 *      external EOA, contract) signers must participate, and the configured
 *      owner set must make it impossible for Steward-managed keys alone to
 *      reach the threshold.
 *
 * The evaluator is pure and fails closed on malformed configuration.
 */

export type SignerCustody = "steward" | "external";

export interface SignerIndependenceSigner {
  address: string;
  roles?: readonly string[];
  custody: SignerCustody;
  /** Stable identifier for the person/device behind this key. */
  physicalSignerId?: string;
}

export interface SignerIndependenceConfig {
  disjointRoles?: ReadonlyArray<readonly [string, string]>;
  requireDistinctPhysicalSigners?: boolean;
  minExternalSigners?: number;
}

export interface SignerIndependenceApproval {
  address: string;
  /** Custody actually used for this signature (overrides the configured one). */
  custody?: SignerCustody;
  physicalSignerId?: string;
}

export interface SignerIndependenceInput {
  config: SignerIndependenceConfig;
  signers: readonly SignerIndependenceSigner[];
  threshold: number;
  /** Signatures collected so far; omit to validate configuration only. */
  approvals?: readonly SignerIndependenceApproval[];
  /** Role a proposer holds; proposers may not approve their own proposal. */
  proposer?: string;
}

export type SignerIndependenceViolationCode =
  | "invalid_config"
  | "role_conflict"
  | "duplicate_physical_signer"
  | "steward_can_satisfy_threshold"
  | "insufficient_external_owners"
  | "insufficient_external_signatures"
  | "unknown_approver"
  | "proposer_self_approval";

export interface SignerIndependenceViolation {
  code: SignerIndependenceViolationCode;
  message: string;
  subjects?: string[];
}

export interface SignerIndependenceResult {
  passed: boolean;
  violations: SignerIndependenceViolation[];
  /** Quorum status for the collected approvals (when supplied). */
  quorum?: {
    distinctApprovers: number;
    externalApprovers: number;
    threshold: number;
    minExternalSigners: number;
    satisfied: boolean;
  };
}

export const SIGNER_INDEPENDENCE_RULE_TYPE = "signer-independence";

const ROLE_PATTERN = /^[a-z][a-z0-9_-]{0,63}$/;

function lower(value: string): string {
  return value.trim().toLowerCase();
}

/** Validate and normalise a config object from untrusted JSON. */
export function parseSignerIndependenceConfig(value: unknown): SignerIndependenceConfig {
  if (value === undefined || value === null) return {};
  if (typeof value !== "object" || Array.isArray(value)) {
    throw new Error("signer independence config must be an object");
  }
  const record = value as Record<string, unknown>;
  const out: SignerIndependenceConfig = {};
  if (record.disjointRoles !== undefined) {
    if (!Array.isArray(record.disjointRoles) || record.disjointRoles.length > 64) {
      throw new Error("disjointRoles must be an array of at most 64 role pairs");
    }
    out.disjointRoles = record.disjointRoles.map((pair) => {
      if (
        !Array.isArray(pair) ||
        pair.length !== 2 ||
        typeof pair[0] !== "string" ||
        typeof pair[1] !== "string" ||
        !ROLE_PATTERN.test(pair[0]) ||
        !ROLE_PATTERN.test(pair[1]) ||
        pair[0] === pair[1]
      ) {
        throw new Error("each disjointRoles entry must be a pair of two distinct role names");
      }
      return [pair[0], pair[1]] as const;
    });
  }
  if (record.requireDistinctPhysicalSigners !== undefined) {
    if (typeof record.requireDistinctPhysicalSigners !== "boolean") {
      throw new Error("requireDistinctPhysicalSigners must be a boolean");
    }
    out.requireDistinctPhysicalSigners = record.requireDistinctPhysicalSigners;
  }
  if (record.minExternalSigners !== undefined) {
    if (
      typeof record.minExternalSigners !== "number" ||
      !Number.isSafeInteger(record.minExternalSigners) ||
      record.minExternalSigners < 0 ||
      record.minExternalSigners > 64
    ) {
      throw new Error("minExternalSigners must be an integer between 0 and 64");
    }
    out.minExternalSigners = record.minExternalSigners;
  }
  return out;
}

function physicalKey(address: string, physicalSignerId: string | undefined): string {
  const id = physicalSignerId?.trim();
  return id ? `id:${id.toLowerCase()}` : `addr:${lower(address)}`;
}

export function evaluateSignerIndependence(
  input: SignerIndependenceInput,
): SignerIndependenceResult {
  const violations: SignerIndependenceViolation[] = [];
  const { config } = input;
  const minExternal = config.minExternalSigners ?? 0;

  if (!Number.isSafeInteger(input.threshold) || input.threshold < 1) {
    return {
      passed: false,
      violations: [{ code: "invalid_config", message: "threshold must be a positive integer" }],
    };
  }
  if (input.signers.length < input.threshold) {
    return {
      passed: false,
      violations: [{ code: "invalid_config", message: "threshold exceeds the number of signers" }],
    };
  }
  if (minExternal > input.threshold) {
    violations.push({
      code: "invalid_config",
      message: "minExternalSigners cannot exceed the threshold",
    });
  }

  const byAddress = new Map<string, SignerIndependenceSigner>();
  for (const signer of input.signers) {
    const key = lower(signer.address);
    if (byAddress.has(key)) {
      violations.push({
        code: "invalid_config",
        message: "signer addresses must be unique",
        subjects: [signer.address],
      });
      continue;
    }
    byAddress.set(key, signer);
  }

  // 1. Disjoint roles: by address and by physical signer.
  const rolesByPhysical = new Map<string, Set<string>>();
  for (const signer of byAddress.values()) {
    const key = physicalKey(signer.address, signer.physicalSignerId);
    const roles = rolesByPhysical.get(key) ?? new Set<string>();
    for (const role of signer.roles ?? []) roles.add(role);
    rolesByPhysical.set(key, roles);
  }
  for (const [left, right] of config.disjointRoles ?? []) {
    const conflicting: string[] = [];
    for (const signer of byAddress.values()) {
      const roles = new Set(signer.roles ?? []);
      const physicalRoles = rolesByPhysical.get(
        physicalKey(signer.address, signer.physicalSignerId),
      );
      if (
        (roles.has(left) && roles.has(right)) ||
        (physicalRoles?.has(left) && physicalRoles.has(right))
      ) {
        conflicting.push(signer.address);
      }
    }
    if (conflicting.length > 0) {
      violations.push({
        code: "role_conflict",
        message: `roles "${left}" and "${right}" must be held by different signers`,
        subjects: conflicting,
      });
    }
  }

  // 2. Distinct physical signers across the configured owner set.
  if (config.requireDistinctPhysicalSigners) {
    const seen = new Map<string, string>();
    for (const signer of byAddress.values()) {
      if (!signer.physicalSignerId?.trim()) continue;
      const key = physicalKey(signer.address, signer.physicalSignerId);
      const previous = seen.get(key);
      if (previous) {
        violations.push({
          code: "duplicate_physical_signer",
          message: "two owner addresses resolve to the same physical signer",
          subjects: [previous, signer.address],
        });
      } else {
        seen.set(key, signer.address);
      }
    }
  }

  // 3. Steward alone must never satisfy the threshold when external signers are required.
  if (minExternal > 0) {
    const externalOwners = [...byAddress.values()].filter(
      (signer) => signer.custody === "external",
    );
    const stewardOwners = byAddress.size - externalOwners.length;
    if (externalOwners.length < minExternal) {
      violations.push({
        code: "insufficient_external_owners",
        message: `at least ${minExternal} external owners are required; ${externalOwners.length} configured`,
      });
    }
    if (stewardOwners > input.threshold - minExternal) {
      violations.push({
        code: "steward_can_satisfy_threshold",
        message: `Steward-managed owners (${stewardOwners}) exceed threshold minus minExternalSigners (${input.threshold - minExternal})`,
      });
    }
  }

  let quorum: SignerIndependenceResult["quorum"];
  if (input.approvals) {
    const approvers = new Map<string, SignerIndependenceApproval>();
    const physical = new Map<string, string>();
    let externalApprovers = 0;
    const proposerApprovalForbidden = (config.disjointRoles ?? []).some(
      ([left, right]) =>
        (left === "proposer" && right === "approver") ||
        (left === "approver" && right === "proposer"),
    );
    for (const approval of input.approvals) {
      const key = lower(approval.address);
      const signer = byAddress.get(key);
      if (!signer) {
        violations.push({
          code: "unknown_approver",
          message: "approval from an address that is not a configured signer",
          subjects: [approval.address],
        });
        continue;
      }
      if (approvers.has(key)) continue;
      const physicalId = approval.physicalSignerId ?? signer.physicalSignerId;
      const pKey = physicalKey(signer.address, physicalId);
      if (config.requireDistinctPhysicalSigners && physical.has(pKey)) {
        violations.push({
          code: "duplicate_physical_signer",
          message: "the same physical signer approved through two owner addresses",
          subjects: [physical.get(pKey) as string, signer.address],
        });
        continue;
      }
      // Custody is the stricter of configured and claimed: a Steward-configured
      // owner can never count as external.
      const custody: SignerCustody =
        signer.custody === "steward" || approval.custody === "steward" ? "steward" : "external";
      if (proposerApprovalForbidden && input.proposer && lower(input.proposer) === key) {
        violations.push({
          code: "proposer_self_approval",
          message: "the proposer cannot approve their own proposal",
          subjects: [signer.address],
        });
        continue;
      }
      physical.set(pKey, signer.address);
      approvers.set(key, approval);
      if (custody === "external") externalApprovers += 1;
    }
    const distinctApprovers = approvers.size;
    const thresholdMet = distinctApprovers >= input.threshold;
    if (thresholdMet && externalApprovers < minExternal) {
      violations.push({
        code: "insufficient_external_signatures",
        message: `quorum requires at least ${minExternal} external signatures; ${externalApprovers} collected`,
      });
    }
    quorum = {
      distinctApprovers,
      externalApprovers,
      threshold: input.threshold,
      minExternalSigners: minExternal,
      satisfied: thresholdMet && externalApprovers >= minExternal,
    };
  }

  return {
    passed: violations.length === 0,
    violations,
    ...(quorum ? { quorum } : {}),
  };
}
