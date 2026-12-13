import { describe, expect, it } from "bun:test";
import {
  HYPERLIQUID_FETCH_TIMEOUT_DEFAULT_MS,
  HYPERLIQUID_FETCH_TIMEOUT_MAX_MS,
  HYPERLIQUID_FETCH_TIMEOUT_MIN_MS,
  parseHyperliquidFetchTimeoutMs,
} from "@stwd/venue-hyperliquid";
import { EFFECT_LEASE_MS } from "../routes/trade-recovery";

// The trade route refreshes the recovery lease right before the Hyperliquid
// /exchange call. The venue timeout must end well inside that lease so the
// post-call checkpoint lands before another worker can take the row over.
const LEASE_MARGIN_MS = 10_000;

describe("Hyperliquid fetch timeout stays inside the recovery lease", () => {
  it("keeps the configurable ceiling plus margin within the lease", () => {
    expect(HYPERLIQUID_FETCH_TIMEOUT_MAX_MS + LEASE_MARGIN_MS).toBeLessThanOrEqual(EFFECT_LEASE_MS);
    expect(HYPERLIQUID_FETCH_TIMEOUT_MAX_MS).toBeLessThan(EFFECT_LEASE_MS);
  });

  it("keeps the default and floor inside the accepted range", () => {
    expect(HYPERLIQUID_FETCH_TIMEOUT_MIN_MS).toBeGreaterThan(0);
    expect(HYPERLIQUID_FETCH_TIMEOUT_DEFAULT_MS).toBeGreaterThanOrEqual(
      HYPERLIQUID_FETCH_TIMEOUT_MIN_MS,
    );
    expect(HYPERLIQUID_FETCH_TIMEOUT_DEFAULT_MS).toBeLessThanOrEqual(
      HYPERLIQUID_FETCH_TIMEOUT_MAX_MS,
    );
  });

  it("refuses any env value at or above the lease", () => {
    expect(() => parseHyperliquidFetchTimeoutMs(String(EFFECT_LEASE_MS))).toThrow();
    expect(() => parseHyperliquidFetchTimeoutMs(String(EFFECT_LEASE_MS - 1))).toThrow();
    expect(() =>
      parseHyperliquidFetchTimeoutMs(String(EFFECT_LEASE_MS - LEASE_MARGIN_MS + 1)),
    ).toThrow();
    expect(parseHyperliquidFetchTimeoutMs(String(EFFECT_LEASE_MS - LEASE_MARGIN_MS))).toBeLessThan(
      EFFECT_LEASE_MS,
    );
  });
});
