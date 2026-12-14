import { describe, expect, test } from "bun:test";
import {
  HYPERLIQUID_FETCH_TIMEOUT_DEFAULT_MS,
  HYPERLIQUID_FETCH_TIMEOUT_MAX_MS,
  HYPERLIQUID_FETCH_TIMEOUT_MIN_MS,
  parseHyperliquidFetchTimeoutMs,
} from "./index";

const message = /HYPERLIQUID_FETCH_TIMEOUT_MS must be an integer from 1000 to 20000/;

describe("parseHyperliquidFetchTimeoutMs", () => {
  test("unset or blank uses the 10 s default", () => {
    expect(HYPERLIQUID_FETCH_TIMEOUT_DEFAULT_MS).toBe(10_000);
    expect(parseHyperliquidFetchTimeoutMs(undefined)).toBe(10_000);
    expect(parseHyperliquidFetchTimeoutMs("")).toBe(10_000);
    expect(parseHyperliquidFetchTimeoutMs("   ")).toBe(10_000);
  });

  test("accepts integers inside the bounds, inclusive", () => {
    expect(parseHyperliquidFetchTimeoutMs("1000")).toBe(HYPERLIQUID_FETCH_TIMEOUT_MIN_MS);
    expect(parseHyperliquidFetchTimeoutMs(" 15000 ")).toBe(15_000);
    expect(parseHyperliquidFetchTimeoutMs("20000")).toBe(HYPERLIQUID_FETCH_TIMEOUT_MAX_MS);
  });

  test("rejects zero and negative values that would disable the timeout", () => {
    expect(() => parseHyperliquidFetchTimeoutMs("0")).toThrow(message);
    expect(() => parseHyperliquidFetchTimeoutMs("-1")).toThrow(message);
    expect(() => parseHyperliquidFetchTimeoutMs("-5000")).toThrow(message);
  });

  test("rejects NaN, garbage and non-decimal spellings", () => {
    for (const raw of ["NaN", "abc", "10s", "1e4", "0x2710", "10_000", "+5000", "5000ms"]) {
      expect(() => parseHyperliquidFetchTimeoutMs(raw)).toThrow(message);
    }
  });

  test("rejects Infinity", () => {
    expect(() => parseHyperliquidFetchTimeoutMs("Infinity")).toThrow(message);
    expect(() => parseHyperliquidFetchTimeoutMs("-Infinity")).toThrow(message);
  });

  test("rejects values below the floor or above the lease-derived ceiling", () => {
    expect(() => parseHyperliquidFetchTimeoutMs("999")).toThrow(message);
    expect(() => parseHyperliquidFetchTimeoutMs("20001")).toThrow(message);
    expect(() => parseHyperliquidFetchTimeoutMs("30000")).toThrow(message);
    expect(() => parseHyperliquidFetchTimeoutMs("99999999999999999999")).toThrow(message);
  });

  test("rejects decimals", () => {
    expect(() => parseHyperliquidFetchTimeoutMs("1500.5")).toThrow(message);
    expect(() => parseHyperliquidFetchTimeoutMs("10000.0")).toThrow(message);
  });
});
