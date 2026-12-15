import { describe, expect, it } from "bun:test";
import {
  assertPinnedAdminForChain,
  computeProtectedReviewDigest,
  countBindingOfficerApprovals,
  evaluateOfficerApprovalStep,
  isProtectedMutationAllowed,
  isValidProtectedAdminAddress,
  isWellFormedReviewDigest,
  PROTECTED_SIGNER_CONFIG_VERSION,
  type ProtectedSignerConfig,
  ProtectedSignerError,
  parseProtectedOfficerApprovals,
  validateProtectedSignerConfig,
} from "../protected-signer";

const ADMIN_BASE = "0xAbCdEf0123456789aBcDeF0123456789AbCdEf01";
const ADMIN_MAINNET = "0x1111111111111111111111111111111111111111";
const OTHER_ADDR = "0x2222222222222222222222222222222222222222";
const ZERO_ADDR = "0x0000000000000000000000000000000000000000";

function sampleConfig(overrides: Partial<ProtectedSignerConfig> = {}): ProtectedSignerConfig {
  return {
    version: PROTECTED_SIGNER_CONFIG_VERSION,
    pinnedAdminByChain: {
      "8453": ADMIN_BASE.toLowerCase(),
    },
    officerUserIds: ["officer-1", "officer-2", "officer-3"],
    requiredApprovals: 2,
    reviewDigestPolicy: "required",
    ...overrides,
  };
}

describe("protected-signer domain invariants", () => {
  describe("validateProtectedSignerConfig", () => {
    it("accepts a valid config and normalizes admin addresses to lowercase", () => {
      const res = validateProtectedSignerConfig({
        pinnedAdminByChain: { "8453": ADMIN_BASE, "1": ADMIN_MAINNET },
        officerUserIds: ["officer-a", "officer-b"],
        requiredApprovals: 2,
      });
      expect(res.ok).toBe(true);
      if (!res.ok) return;
      expect(res.config).toEqual({
        version: 1,
        pinnedAdminByChain: {
          "1": ADMIN_MAINNET.toLowerCase(),
          "8453": ADMIN_BASE.toLowerCase(),
        },
        officerUserIds: ["officer-a", "officer-b"],
        requiredApprovals: 2,
        reviewDigestPolicy: "required",
      });
    });

    it("rejects unknown fields, zero addresses, empty chains, duplicate officers, and M > N", () => {
      expect(isValidProtectedAdminAddress(ZERO_ADDR)).toBe(false);
      expect(isValidProtectedAdminAddress(ADMIN_BASE)).toBe(true);

      const unknownField = validateProtectedSignerConfig({
        ...sampleConfig(),
        extraField: true,
      });
      expect(unknownField.ok).toBe(false);
      if (!unknownField.ok) expect(unknownField.code).toBe("PROTECTED_CONFIG_INVALID");

      const zeroAdmin = validateProtectedSignerConfig({
        pinnedAdminByChain: { "8453": ZERO_ADDR },
        officerUserIds: ["officer-1"],
        requiredApprovals: 1,
      });
      expect(zeroAdmin.ok).toBe(false);

      const emptyChains = validateProtectedSignerConfig({
        pinnedAdminByChain: {},
        officerUserIds: ["officer-1"],
        requiredApprovals: 1,
      });
      expect(emptyChains.ok).toBe(false);

      const duplicateOfficers = validateProtectedSignerConfig({
        pinnedAdminByChain: { "8453": ADMIN_BASE },
        officerUserIds: ["officer-1", "officer-1"],
        requiredApprovals: 2,
      });
      expect(duplicateOfficers.ok).toBe(false);

      const thresholdTooHigh = validateProtectedSignerConfig({
        pinnedAdminByChain: { "8453": ADMIN_BASE },
        officerUserIds: ["officer-1", "officer-2"],
        requiredApprovals: 3,
      });
      expect(thresholdTooHigh.ok).toBe(false);

      const badPolicy = validateProtectedSignerConfig({
        ...sampleConfig(),
        reviewDigestPolicy: "optional",
      });
      expect(badPolicy.ok).toBe(false);
    });
  });

  describe("assertPinnedAdminForChain", () => {
    it("allows pinned admin case-insensitively and throws fail-closed on unpinned chain or mismatch", () => {
      const cfg = sampleConfig();
      expect(() => assertPinnedAdminForChain(cfg, 8453, ADMIN_BASE)).not.toThrow();
      expect(() => assertPinnedAdminForChain(cfg, "8453", ADMIN_BASE.toLowerCase())).not.toThrow();

      try {
        assertPinnedAdminForChain(cfg, 1, ADMIN_BASE);
        expect.unreachable("should have thrown PROTECTED_CHAIN_UNPINNED");
      } catch (err) {
        expect(err).toBeInstanceOf(ProtectedSignerError);
        expect((err as ProtectedSignerError).code).toBe("PROTECTED_CHAIN_UNPINNED");
      }

      try {
        assertPinnedAdminForChain(cfg, 8453, OTHER_ADDR);
        expect.unreachable("should have thrown PROTECTED_ADMIN_MISMATCH");
      } catch (err) {
        expect(err).toBeInstanceOf(ProtectedSignerError);
        expect((err as ProtectedSignerError).code).toBe("PROTECTED_ADMIN_MISMATCH");
      }
    });
  });

  describe("computeProtectedReviewDigest", () => {
    it("produces deterministic sha256 digests normalizing address/calldata casing and empty data", () => {
      const d1 = computeProtectedReviewDigest({
        tenantId: "tenant-1",
        agentId: "agent-1",
        chainId: 8453,
        to: ADMIN_BASE,
        value: "0",
        data: "0xAbCd",
      });
      const d2 = computeProtectedReviewDigest({
        tenantId: "tenant-1",
        agentId: "agent-1",
        chainId: 8453,
        to: ADMIN_BASE.toLowerCase(),
        value: "0",
        data: "0xabcd",
      });
      expect(isWellFormedReviewDigest(d1)).toBe(true);
      expect(d1).toBe(d2);

      const dEmpty1 = computeProtectedReviewDigest({
        tenantId: "tenant-1",
        agentId: "agent-1",
        chainId: 8453,
        to: ADMIN_BASE,
        value: "100",
        data: "",
      });
      const dEmpty2 = computeProtectedReviewDigest({
        tenantId: "tenant-1",
        agentId: "agent-1",
        chainId: 8453,
        to: ADMIN_BASE,
        value: "100",
        data: "0x",
      });
      expect(dEmpty1).toBe(dEmpty2);
      expect(dEmpty1).not.toBe(d1);
    });
  });

  describe("evaluateOfficerApprovalStep", () => {
    const cfg = sampleConfig();
    const expectedDigest = computeProtectedReviewDigest({
      tenantId: "tenant-1",
      agentId: "agent-1",
      chainId: 8453,
      to: ADMIN_BASE,
      value: "0",
      data: "0x1234",
    });

    it("enforces eligibility, SoD, duplicate prevention, digest binding, and M-of-N progression", () => {
      const ineligible = evaluateOfficerApprovalStep({
        config: cfg,
        proposerUserId: "officer-1",
        existingApprovals: [],
        approverUserId: "outsider",
        suppliedReviewDigest: expectedDigest,
        expectedReviewDigest: expectedDigest,
      });
      expect(ineligible.ok).toBe(false);
      if (!ineligible.ok) expect(ineligible.code).toBe("OFFICER_NOT_ELIGIBLE");

      const selfApprove = evaluateOfficerApprovalStep({
        config: cfg,
        proposerUserId: "officer-1",
        existingApprovals: [],
        approverUserId: "officer-1",
        suppliedReviewDigest: expectedDigest,
        expectedReviewDigest: expectedDigest,
      });
      expect(selfApprove.ok).toBe(false);
      if (!selfApprove.ok) expect(selfApprove.code).toBe("OFFICER_SELF_APPROVAL_FORBIDDEN");

      const wrongDigest = evaluateOfficerApprovalStep({
        config: cfg,
        proposerUserId: "officer-1",
        existingApprovals: [],
        approverUserId: "officer-2",
        suppliedReviewDigest: `sha256:${"0".repeat(64)}`,
        expectedReviewDigest: expectedDigest,
      });
      expect(wrongDigest.ok).toBe(false);
      if (!wrongDigest.ok) expect(wrongDigest.code).toBe("REVIEW_DIGEST_MISMATCH");

      const step1 = evaluateOfficerApprovalStep({
        config: cfg,
        proposerUserId: "officer-1",
        existingApprovals: [],
        approverUserId: "officer-2",
        suppliedReviewDigest: expectedDigest,
        expectedReviewDigest: expectedDigest,
      });
      expect(step1.ok).toBe(true);
      if (!step1.ok) return;
      expect(step1.satisfied).toBe(false);
      expect(step1.remaining).toBe(1);
      expect(step1.approvals).toHaveLength(1);

      const dup = evaluateOfficerApprovalStep({
        config: cfg,
        proposerUserId: "officer-1",
        existingApprovals: step1.approvals,
        approverUserId: "officer-2",
        suppliedReviewDigest: expectedDigest,
        expectedReviewDigest: expectedDigest,
      });
      expect(dup.ok).toBe(false);
      if (!dup.ok) expect(dup.code).toBe("OFFICER_DUPLICATE_APPROVAL");

      const step2 = evaluateOfficerApprovalStep({
        config: cfg,
        proposerUserId: "officer-1",
        existingApprovals: step1.approvals,
        approverUserId: "officer-3",
        suppliedReviewDigest: expectedDigest,
        expectedReviewDigest: expectedDigest,
      });
      expect(step2.ok).toBe(true);
      if (!step2.ok) return;
      expect(step2.satisfied).toBe(true);
      expect(step2.remaining).toBe(0);
      expect(step2.approvals).toHaveLength(2);

      // Stale / malformed approvals never count
      expect(
        countBindingOfficerApprovals(
          cfg,
          [
            ...step2.approvals,
            {
              userId: "outsider",
              approvedAt: "2026-01-01T00:00:00.000Z",
              reviewDigest: expectedDigest,
            },
            {
              userId: "officer-1",
              approvedAt: "2026-01-01T00:00:00.000Z",
              reviewDigest: expectedDigest,
            },
          ],
          expectedDigest,
          "officer-1",
        ),
      ).toBe(2);
    });
  });

  describe("isProtectedMutationAllowed & parseProtectedOfficerApprovals", () => {
    it("allows tightening (adding chain or raising M) and rejects loosening or unprotecting", () => {
      const current = sampleConfig();

      const tighten = isProtectedMutationAllowed({
        current: { isProtected: true, protectedConfig: current },
        next: {
          isProtected: true,
          protectedConfig: {
            ...current,
            pinnedAdminByChain: {
              ...current.pinnedAdminByChain,
              "1": ADMIN_MAINNET,
            },
            requiredApprovals: 3,
          },
        },
      });
      expect(tighten.ok).toBe(true);

      const unprotect = isProtectedMutationAllowed({
        current: { isProtected: true, protectedConfig: current },
        next: { isProtected: false, protectedConfig: null },
      });
      expect(unprotect.ok).toBe(false);
      if (!unprotect.ok) expect(unprotect.code).toBe("PROTECTED_MUTATION_FORBIDDEN");

      const lowerThreshold = isProtectedMutationAllowed({
        current: { isProtected: true, protectedConfig: current },
        next: { isProtected: true, protectedConfig: { ...current, requiredApprovals: 1 } },
      });
      expect(lowerThreshold.ok).toBe(false);

      const repointAdmin = isProtectedMutationAllowed({
        current: { isProtected: true, protectedConfig: current },
        next: {
          isProtected: true,
          protectedConfig: { ...current, pinnedAdminByChain: { "8453": OTHER_ADDR } },
        },
      });
      expect(repointAdmin.ok).toBe(false);

      const parsed = parseProtectedOfficerApprovals([
        { userId: "officer-1", approvedAt: "2026-01-01T00:00:00.000Z", reviewDigest: "sha256:abc" },
        { userId: 123 },
        null,
      ]);
      expect(parsed).toHaveLength(1);
    });
  });
});
