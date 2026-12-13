/**
 * Transport-boundary classification of Hyperliquid `/exchange` order responses
 * (#765 slice A, design D1). The raw bodies below follow the documented
 * exchange response shapes already used by this package's fixtures:
 * `{status:"ok",response:{type:"order",data:{statuses:[...]}}}` with a single
 * `filled`, `resting` or `error` status, and the action-level `{status:"err",
 * response:"..."}` envelope.
 */
import { describe, expect, test } from "bun:test";
import { normalizeOrderResult, submitOrder } from "./index";

const ok = (statuses: unknown[]) => ({
  status: "ok",
  response: { type: "order", data: { statuses } },
});

const TABLE: ReadonlyArray<{
  name: string;
  raw: unknown;
  kind: "accepted" | "rejected" | "unknown";
  status: string;
  orderId?: string;
  error?: string;
}> = [
  {
    name: "filled",
    raw: ok([{ filled: { oid: 7, totalSz: "1", avgPx: "40" } }]),
    kind: "accepted",
    status: "filled",
    orderId: "7",
  },
  {
    name: "resting",
    raw: ok([{ resting: { oid: 77738308 } }]),
    kind: "accepted",
    status: "resting",
    orderId: "77738308",
  },
  {
    name: "documented per-order error",
    raw: ok([{ error: "Order must have minimum value of $10." }]),
    kind: "rejected",
    status: "rejected",
    error: "Order must have minimum value of $10.",
  },
  {
    name: "bare err with no statuses",
    raw: { status: "err", response: "Order could not be processed" },
    kind: "unknown",
    status: "err",
  },
  {
    name: "bare err with an object response",
    raw: { status: "err", response: { reason: "x" } },
    kind: "unknown",
    status: "err",
  },
  { name: "ok with empty status object", raw: ok([{}]), kind: "unknown", status: "unknown" },
  { name: "ok with no statuses", raw: ok([]), kind: "unknown", status: "unknown" },
  {
    name: "ok with two statuses",
    raw: ok([{ resting: { oid: 1 } }, { resting: { oid: 2 } }]),
    kind: "unknown",
    status: "unknown",
  },
  {
    name: "unlisted string status",
    raw: ok(["waitingForFill"]),
    kind: "unknown",
    status: "unknown",
  },
  {
    name: "filled without an oid",
    raw: ok([{ filled: { totalSz: "1" } }]),
    kind: "unknown",
    status: "unknown",
  },
  {
    name: "resting with a non-numeric oid",
    raw: ok([{ resting: { oid: "abc" } }]),
    kind: "unknown",
    status: "unknown",
  },
  { name: "empty error string", raw: ok([{ error: "" }]), kind: "unknown", status: "unknown" },
  { name: "blank error string", raw: ok([{ error: "   " }]), kind: "unknown", status: "unknown" },
  {
    name: "contradictory error plus filled",
    raw: ok([{ error: "failed", filled: { oid: 1, totalSz: "1", avgPx: "10" } }]),
    kind: "unknown",
    status: "unknown",
  },
  {
    name: "contradictory error plus resting",
    raw: ok([{ error: "failed", resting: { oid: 2 } }]),
    kind: "unknown",
    status: "unknown",
  },
  {
    name: "contradictory filled plus resting",
    raw: ok([{ filled: { oid: 3, totalSz: "1", avgPx: "10" }, resting: { oid: 4 } }]),
    kind: "unknown",
    status: "unknown",
  },
  {
    name: "contradictory error plus malformed filled",
    raw: ok([{ error: "failed", filled: "x" }]),
    kind: "unknown",
    status: "unknown",
  },
  {
    name: "error with an extra non-outcome key stays a rejection",
    raw: ok([{ error: "Insufficient margin", note: "x" }]),
    kind: "rejected",
    status: "rejected",
    error: "Insufficient margin",
  },
  {
    name: "wrong response type",
    raw: {
      status: "ok",
      response: { type: "cancel", data: { statuses: [{ resting: { oid: 1 } }] } },
    },
    kind: "unknown",
    status: "unknown",
  },
  { name: "ok with no response", raw: { status: "ok" }, kind: "unknown", status: "unknown" },
  { name: "null body", raw: null, kind: "unknown", status: "unknown" },
  { name: "array body", raw: [], kind: "unknown", status: "unknown" },
  { name: "string body", raw: "ok", kind: "unknown", status: "unknown" },
];

describe("normalizeOrderResult classification table", () => {
  for (const row of TABLE) {
    test(`${row.name} -> ${row.kind}`, () => {
      const result = normalizeOrderResult(row.raw);
      expect(result.kind).toBe(row.kind);
      expect(result.status).toBe(row.status);
      if (row.orderId !== undefined) expect(result.orderId).toBe(row.orderId);
      if (row.error !== undefined) expect(result.error).toBe(row.error);
      expect(result.raw).toEqual(row.raw);
    });
  }

  test("filled carries size and average price", () => {
    const result = normalizeOrderResult(
      ok([{ filled: { oid: 7, totalSz: "1.5", avgPx: "40.25" } }]),
    );
    expect(result).toMatchObject({ kind: "accepted", filledQty: 1.5, avgPrice: 40.25 });
  });
});

describe("submitOrder classifies raw transport bodies", () => {
  const signed = {
    action: { type: "order" },
    nonce: 1,
    signature: { r: "0x1", s: "0x2", v: 27 },
  };
  const via = (status: number, body: unknown) =>
    submitOrder(signed as never, {
      baseUrl: "http://hl.invalid",
      transport: { fetch: async () => new Response(JSON.stringify(body), { status }) },
    });

  test("HTTP 200 bare err is unknown, not a rejection", async () => {
    const result = await via(200, { status: "err", response: "Order could not be processed" });
    expect(result.kind).toBe("unknown");
    expect(result.status).toBe("err");
  });

  test("HTTP 200 documented per-order error is a rejection", async () => {
    const result = await via(200, ok([{ error: "Insufficient margin" }]));
    expect(result).toMatchObject({ kind: "rejected", error: "Insufficient margin" });
  });

  test("non-2xx still throws (transport failure, unknown outcome)", async () => {
    await expect(via(502, { error: "bad gateway" })).rejects.toThrow("returned 502");
  });
});
