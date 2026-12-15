import { expect, test } from "bun:test";
import { isExpired } from "../store.js";

test("only null means a grant has no expiry", () => {
  const now = new Date("2030-01-01T00:00:00Z");
  for (const value of ["", "not a timestamp", new Date(Number.NaN), now]) {
    expect(isExpired(value, now)).toBe(true);
  }
  expect(isExpired(null, now)).toBe(false);
  expect(isExpired("2031-01-01T00:00:00Z", now)).toBe(false);
});
