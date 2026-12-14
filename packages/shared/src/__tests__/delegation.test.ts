import { describe, expect, test } from "bun:test";
import {
  assertAttenuatedScope,
  assertChainBudgetHeadroom,
  assertValidDelegationChain,
  type DelegationChildRequest,
  DelegationError,
  type DelegationGrantShape,
  MAX_DELEGATION_DEPTH,
  normalizeDelegationScope,
  parseAtomicAmount,
  resolveEffectiveFromChain,
  walkDelegationChain,
} from "../delegation.js";

const FUTURE = new Date(Date.now() + 3_600_000);
const LATER = new Date(Date.now() + 7_200_000);

function grant(overrides: Partial<DelegationGrantShape> = {}): DelegationGrantShape {
  return {
    id: "root",
    tenantId: "t1",
    parentGrantId: null,
    rootGrantId: "root",
    resourceScope: {
      operations: ["sign", "transfer"],
      resources: ["wallet:a", "wallet:b"],
      hosts: ["api.example.com"],
      chains: [1, 8453],
    },
    budgetLimitAtomic: "100",
    budgetSpentAtomic: "0",
    budgetReservedAtomic: "0",
    canDelegate: true,
    depth: 0,
    maxDepth: 3,
    approvalRequired: false,
    approvalQuorum: 0,
    status: "active",
    expiresAt: FUTURE,
    ...overrides,
  };
}

function child(overrides: Partial<DelegationChildRequest> = {}): DelegationChildRequest {
  return {
    resourceScope: {
      operations: ["sign"],
      resources: ["wallet:a"],
      hosts: ["api.example.com"],
      chains: [8453],
    },
    budgetLimitAtomic: "80",
    maxDepth: 3,
    expiresAt: FUTURE,
    ...overrides,
  };
}

function code(fn: () => unknown): string | undefined {
  try {
    fn();
  } catch (error) {
    if (error instanceof DelegationError) return error.code;
    throw error;
  }
  return undefined;
}

describe("monotonic attenuation", () => {
  test("accepts a narrowing child and assigns depth parent + 1", () => {
    expect(assertAttenuatedScope(grant(), child())).toEqual({ depth: 1 });
  });

  test("rejects widened operations, resources, hosts, and chains", () => {
    const base = child().resourceScope;
    expect(
      code(() =>
        assertAttenuatedScope(
          grant(),
          child({ resourceScope: { ...base, operations: ["sign", "admin"] } }),
        ),
      ),
    ).toBe("scope_widened");
    expect(
      code(() =>
        assertAttenuatedScope(
          grant(),
          child({ resourceScope: { ...base, resources: ["wallet:c"] } }),
        ),
      ),
    ).toBe("scope_widened");
    expect(
      code(() =>
        assertAttenuatedScope(
          grant(),
          child({ resourceScope: { ...base, hosts: ["evil.example.com"] } }),
        ),
      ),
    ).toBe("scope_widened");
    // Dropping a restricted dimension means "unrestricted" -> widening.
    const { hosts: _hosts, ...withoutHosts } = base;
    expect(code(() => assertAttenuatedScope(grant(), child({ resourceScope: withoutHosts })))).toBe(
      "scope_widened",
    );
    expect(
      code(() =>
        assertAttenuatedScope(grant(), child({ resourceScope: { ...base, chains: [10] } })),
      ),
    ).toBe("scope_widened");
  });

  test("rejects widened expiry, including an unbounded child of a bounded parent", () => {
    expect(code(() => assertAttenuatedScope(grant(), child({ expiresAt: LATER })))).toBe(
      "expiry_widened",
    );
    expect(code(() => assertAttenuatedScope(grant(), child({ expiresAt: null })))).toBe(
      "expiry_widened",
    );
  });

  test("rejects widened or unbounded budget under a bounded parent", () => {
    expect(code(() => assertAttenuatedScope(grant(), child({ budgetLimitAtomic: "101" })))).toBe(
      "budget_widened",
    );
    expect(code(() => assertAttenuatedScope(grant(), child({ budgetLimitAtomic: null })))).toBe(
      "budget_widened",
    );
    expect(code(() => assertAttenuatedScope(grant(), child({ budgetLimitAtomic: "-1" })))).toBe(
      "invalid_budget",
    );
    // wei-scale values compare exactly as BigInt.
    const big = grant({ budgetLimitAtomic: "1000000000000000000000" });
    expect(
      code(() =>
        assertAttenuatedScope(big, child({ budgetLimitAtomic: "1000000000000000000001" })),
      ),
    ).toBe("budget_widened");
    expect(
      assertAttenuatedScope(big, child({ budgetLimitAtomic: "999999999999999999999" })),
    ).toEqual({ depth: 1 });
  });

  test("rejects widened maxDepth and depth beyond the parent ceiling", () => {
    expect(code(() => assertAttenuatedScope(grant(), child({ maxDepth: 4 })))).toBe(
      "depth_widened",
    );
    const atCeiling = grant({ depth: 3, maxDepth: 3 });
    expect(code(() => assertAttenuatedScope(atCeiling, child()))).toBe("depth_exceeded");
    const system = grant({ depth: MAX_DELEGATION_DEPTH, maxDepth: MAX_DELEGATION_DEPTH });
    expect(code(() => assertAttenuatedScope(system, child({ maxDepth: 8 })))).toBe(
      "depth_exceeded",
    );
  });

  test("rejects delegation from a canDelegate=false parent", () => {
    expect(code(() => assertAttenuatedScope(grant({ canDelegate: false }), child()))).toBe(
      "delegation_forbidden",
    );
  });
});

describe("chain walk", () => {
  const root = grant();
  const mid = grant({ id: "mid", parentGrantId: "root", depth: 1 });
  const leaf = grant({ id: "leaf", parentGrantId: "mid", depth: 2 });
  const byId = new Map([root, mid, leaf].map((row) => [row.id, row]));

  test("walks leaf to root and validates", () => {
    const chain = walkDelegationChain("leaf", (id) => byId.get(id));
    expect(chain.map((row) => row.id)).toEqual(["leaf", "mid", "root"]);
    expect(() => assertValidDelegationChain(chain, "t1")).not.toThrow();
  });

  test("detects cycles", () => {
    const a = grant({ id: "a", parentGrantId: "b", depth: 1 });
    const b = grant({ id: "b", parentGrantId: "a", depth: 1 });
    const cyclic = new Map([a, b].map((row) => [row.id, row]));
    expect(code(() => walkDelegationChain("a", (id) => cyclic.get(id)))).toBe("cycle_detected");
  });

  test("bounds walk depth even without a cycle", () => {
    const rows = new Map<string, DelegationGrantShape>();
    for (let i = 0; i < 20; i++) {
      rows.set(`g${i}`, grant({ id: `g${i}`, parentGrantId: `g${i + 1}`, depth: 1 }));
    }
    expect(code(() => walkDelegationChain("g0", (id) => rows.get(id)))).toBe("depth_exceeded");
  });

  test("rejects missing, cross-tenant, revoked, and expired ancestors", () => {
    expect(
      code(() => walkDelegationChain("leaf", (id) => (id === "mid" ? undefined : byId.get(id)))),
    ).toBe("ancestor_missing");
    expect(
      code(() => assertValidDelegationChain([leaf, mid, grant({ tenantId: "t2" })], "t1")),
    ).toBe("ancestor_cross_tenant");
    expect(
      code(() => assertValidDelegationChain([leaf, mid, grant({ status: "revoked" })], "t1")),
    ).toBe("ancestor_revoked");
    expect(
      code(() =>
        assertValidDelegationChain(
          [leaf, mid, grant({ expiresAt: new Date(Date.now() - 1000) })],
          "t1",
        ),
      ),
    ).toBe("ancestor_expired");
  });
});

describe("approval-obligation union", () => {
  test("parent quorum 2 dominates a child that sets 0", () => {
    const root = grant({ approvalRequired: true, approvalQuorum: 2 });
    const kid = grant({
      id: "kid",
      parentGrantId: "root",
      depth: 1,
      approvalRequired: false,
      approvalQuorum: 0,
    });
    const effective = resolveEffectiveFromChain([kid, root]);
    expect(effective.approvalRequired).toBe(true);
    expect(effective.approvalQuorum).toBeGreaterThanOrEqual(2);
  });

  test("takes the max quorum anywhere in the chain and the earliest expiry", () => {
    const root = grant({ approvalQuorum: 1, approvalRequired: true, expiresAt: LATER });
    const mid = grant({
      id: "mid",
      parentGrantId: "root",
      depth: 1,
      approvalQuorum: 3,
      expiresAt: FUTURE,
    });
    const leaf = grant({ id: "leaf", parentGrantId: "mid", depth: 2, approvalQuorum: 0 });
    const effective = resolveEffectiveFromChain([leaf, mid, root]);
    expect(effective.approvalQuorum).toBe(3);
    expect(effective.expiresAt).toBe(FUTURE.toISOString());
  });
});

describe("shared budget headroom", () => {
  test("sibling usage on the shared parent bounds a second sibling", () => {
    const parent = grant({ budgetLimitAtomic: "100", budgetReservedAtomic: "60" });
    const siblingB = grant({ id: "b", parentGrantId: "root", depth: 1, budgetLimitAtomic: "80" });
    expect(code(() => assertChainBudgetHeadroom([siblingB, parent], 50n))).toBe("budget_exceeded");
    expect(() => assertChainBudgetHeadroom([siblingB, parent], 40n)).not.toThrow();
  });

  test("rejects non-canonical amounts", () => {
    expect(code(() => parseAtomicAmount("01"))).toBe("invalid_budget");
    expect(code(() => parseAtomicAmount("1.5"))).toBe("invalid_budget");
    expect(parseAtomicAmount("0")).toBe(0n);
  });
});

describe("scope normalization", () => {
  test("dedupes, sorts, lowercases hosts, and rejects unknown keys", () => {
    expect(
      normalizeDelegationScope({
        operations: ["b", "a", "a"],
        resources: [],
        hosts: ["API.example.com"],
        chains: [8453, 1, 1],
      }),
    ).toEqual({
      operations: ["a", "b"],
      resources: [],
      hosts: ["api.example.com"],
      chains: [1, 8453],
    });
    expect(
      code(() => normalizeDelegationScope({ operations: ["a"], resources: [], extra: 1 })),
    ).toBe("invalid_scope");
    expect(code(() => normalizeDelegationScope({ operations: [], resources: [] }))).toBe(
      "invalid_scope",
    );
  });
});
