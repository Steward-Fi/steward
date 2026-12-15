import { describe, expect, it } from "bun:test";
import {
  assertAttenuatedScope,
  type DelegationChildRequest,
  DelegationError,
  type DelegationGrantShape,
  normalizeDelegationScope,
  // Source, not the built package: a stale build must not hide a divergence.
} from "../../../shared/src/delegation";

// Same parsed inputs and verdicts as Witnesses in dafny/delegation_attenuation.dfy.
const parent: DelegationGrantShape = {
  id: "root",
  tenantId: "t",
  parentGrantId: null,
  rootGrantId: "root",
  status: "active",
  resourceScope: normalizeDelegationScope({
    operations: ["sign", "send"],
    resources: ["wallet"],
    hosts: ["API"],
    chains: [1, 2],
  }),
  budgetLimitAtomic: "9007199254740992",
  expiresAt: new Date(2000),
  maxDepth: 3,
  depth: 0,
  canDelegate: true,
  approvalRequired: false,
  approvalQuorum: 0,
};
const child = {
  resourceScope: { operations: ["sign"], resources: [], hosts: [], chains: [1] },
  budgetLimitAtomic: "0",
  expiresAt: new Date(1000).toISOString(),
  maxDepth: 2,
  canDelegate: true,
  approvalQuorum: 64,
} satisfies DelegationChildRequest;
const scope = child.resourceScope;
const unbounded = {
  budgetLimitAtomic: null,
  expiresAt: null,
  resourceScope: { operations: ["sign"], resources: [] },
};

type Case = [
  string,
  Partial<DelegationChildRequest>,
  DelegationError["code"] | "ok",
  Partial<DelegationGrantShape>?,
];
const cases: Case[] = [
  ["narrow all dimensions", {}, "ok"],
  ["leaf at its ceiling", { canDelegate: false }, "ok", { ...child, depth: 1 }],
  [
    "equal limits",
    { budgetLimitAtomic: parent.budgetLimitAtomic, expiresAt: new Date(2000).toISOString() },
    "ok",
  ],
  ["one atomic unit above", { budgetLimitAtomic: "9007199254740993" }, "budget_widened"],
  ["drop budget", { budgetLimitAtomic: null }, "budget_widened"],
  ["explicit null expiry", { expiresAt: null }, "expiry_widened"],
  ["one ms late", { expiresAt: new Date(2001) }, "expiry_widened"],
  [
    "omit hosts",
    { resourceScope: { operations: ["sign"], resources: [], chains: [1] } },
    "scope_widened",
  ],
  ["foreign chain", { resourceScope: { ...scope, chains: [3] } }, "scope_widened"],
  ["literal star", { resourceScope: { ...scope, operations: ["*"] } }, "scope_widened"],
  ["delegate at ceiling", { maxDepth: 1 }, "depth_exceeded"],
  ["quorum above 64", { approvalQuorum: 65 }, "invalid_scope"],
  ["unbounded to bounded", {}, "ok", unbounded],
  ["keep unrestricted", unbounded, "ok", unbounded],
  [
    "parent star is not a wildcard",
    {},
    "scope_widened",
    { resourceScope: { ...scope, operations: ["*"] } },
  ],
  ["foreign resource", { resourceScope: { ...scope, resources: ["other"] } }, "scope_widened"],
  ["empty ops at helper boundary", { resourceScope: { ...scope, operations: [] } }, "ok"],
  [
    "empty hosts are restrictive",
    { resourceScope: { ...scope, hosts: ["api"] } },
    "scope_widened",
    { resourceScope: scope },
  ],
  ["canonical host", { resourceScope: { ...scope, hosts: ["api"] } }, "ok"],
  [
    "omit chains",
    { resourceScope: { operations: ["sign"], resources: [], hosts: [] } },
    "scope_widened",
  ],
  ["nondelegating parent", {}, "delegation_forbidden", { canDelegate: false }],
  ["max depth below child depth", { maxDepth: 0 }, "depth_widened"],
  ["child exceeds system ceiling", { maxDepth: 9 }, "depth_widened", { maxDepth: 9 }],
  [
    "restrict unrestricted chains",
    {},
    "ok",
    { resourceScope: { operations: ["sign", "send"], resources: ["wallet"], hosts: ["api"] } },
  ],
  ["raise max depth", { maxDepth: 4 }, "depth_widened"],
  ["system depth ceiling", { maxDepth: 9 }, "depth_exceeded", { depth: 8, maxDepth: 9 }],
  [
    "invalid decimal even without parent cap",
    { budgetLimitAtomic: "01" },
    "invalid_budget",
    unbounded,
  ],
  ["invalid timestamp", { expiresAt: "invalid" }, "invalid_scope", unbounded],
];

describe("Dafny attenuation conformance", () => {
  for (const [name, request, expected, overrides] of cases) {
    it(name, () => {
      const p = { ...parent, ...overrides };
      let verdict: Case[2] = "ok";
      try {
        expect(assertAttenuatedScope(p, { ...child, ...request })).toEqual({ depth: p.depth + 1 });
      } catch (error) {
        if (!(error instanceof DelegationError)) throw error;
        verdict = error.code;
      }
      expect(verdict).toBe(expected);
    });
  }
  it("rejects empty operations before the helper", () => {
    expect(() => normalizeDelegationScope({ ...scope, operations: [] })).toThrow(
      "operations must not be empty",
    );
  });
});
