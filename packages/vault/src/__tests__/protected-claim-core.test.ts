import { expect, test } from "bun:test";
import { DispatchBoundary, OneShotDispatchRegistry } from "../protected-claim-core";

test("a permit cannot be serialized, transferred between registries, or consumed twice", () => {
  const owner = new OneShotDispatchRegistry<object>(),
    foreign = new OneShotDispatchRegistry<object>(),
    binding = Object.freeze({ scope: "test" });
  const permit = owner.issue(binding);
  expect(() => JSON.stringify(permit)).toThrow();
  expect(() => structuredClone(permit)).toThrow();
  expect(foreign.take(permit)).toBeUndefined();
  expect(owner.take({ ...permit })).toBeUndefined();
  expect(owner.take(permit)).toBe(binding);
  expect(owner.take(permit)).toBeUndefined();
});
test("the signer boundary permits one call even when the first call fails", () => {
  const edge = new DispatchBoundary();
  expect(edge.started).toBe(false);
  expect(edge.enter()).toBe(true);
  expect(edge.enter()).toBe(false);
  expect(edge.started).toBe(true);
});
