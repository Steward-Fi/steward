import { describe, expect, it } from "bun:test";
import { isOrphanSettle } from "../replay/delegation-chains-adapter";
import type { ItfValue } from "../replay/itf";

// Model grants: 1 root (revoked), 2 child of 1 (revoked), 3 child of 2
// (missed, still active), 4 a separate healthy root.
function grant(parent: number, revoked: boolean, live = true): Record<string, ItfValue> {
  return { live, parent, revoked };
}
const preGrants = new Map<ItfValue, ItfValue>([
  [1, grant(0, true)],
  [2, grant(1, true)],
  [3, grant(2, false)],
  [4, grant(0, false)],
]);

describe("delegation replay orphan_settled classifier", () => {
  it("counts a settle on an outstanding missed grant under a revoked ancestor", () => {
    expect(isOrphanSettle(preGrants, new Set([3]), 3)).toBe(true);
  });
  it("does not count a healthy grant settled after an unrelated miss", () => {
    expect(isOrphanSettle(preGrants, new Set([3]), 4)).toBe(false);
  });
  it("does not count a grant that is not an outstanding miss", () => {
    expect(isOrphanSettle(preGrants, new Set(), 3)).toBe(false);
  });
  it("does not count a missed grant that a later cascade revoked", () => {
    const repaired = new Map(preGrants);
    repaired.set(3, grant(2, true));
    expect(isOrphanSettle(repaired, new Set([3]), 3)).toBe(false);
  });
  it("does not count a missed grant whose chain has no revoked ancestor", () => {
    const healthy = new Map(preGrants);
    healthy.set(1, grant(0, false));
    healthy.set(2, grant(1, false));
    expect(isOrphanSettle(healthy, new Set([3]), 3)).toBe(false);
  });
});
