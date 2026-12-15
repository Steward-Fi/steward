/** #765: Polymarket lookup evidence must prove THIS order landed (D1b parity). */
import { describe, expect, it } from "bun:test";
import { polymarketOrderStatusEvidence } from "../routes/trade-recovery";

const HASH = `0x${"ab".repeat(32)}`;
const order = (fields: Record<string, unknown>) => ({
  id: HASH,
  status: "MATCHED",
  size_matched: "20",
  price: "0.5",
  ...fields,
});

describe("polymarketOrderStatusEvidence", () => {
  const unresolved: Array<[string, unknown]> = [
    ["null body", null],
    ["array body", [order({})]],
    ["empty object", {}],
    ["error object", { error: "not found", status: 404 }],
    ["error carried next to an id", order({ error: "order not found" })],
    ["missing id", order({ id: undefined })],
    ["empty id", order({ id: "" })],
    ["non-string id", order({ id: 42 })],
    ["mismatched id", order({ id: `0x${"cd".repeat(32)}` })],
    ["missing status", order({ status: undefined })],
    ["unknown status", order({ status: "SOMETHING_NEW" })],
    ["unmatched status", order({ status: "UNMATCHED" })],
    ["canceled status", order({ status: "CANCELED" })],
    ["numeric status", order({ status: 200 })],
  ];
  for (const [name, body] of unresolved) {
    it(`returns null for ${name}`, () => {
      expect(polymarketOrderStatusEvidence(body, HASH)).toBeNull();
    });
  }

  it("returns null when the journal has no identity", () => {
    expect(polymarketOrderStatusEvidence(order({}), "")).toBeNull();
  });

  it("accepts a matching hash with an affirmative status", () => {
    expect(
      polymarketOrderStatusEvidence(order({ id: HASH.toUpperCase().replace("0X", "0x") }), HASH),
    ).toEqual({
      orderId: HASH,
      status: "matched",
      filledQty: 20,
      avgPrice: 0.5,
    });
    expect(
      polymarketOrderStatusEvidence(
        order({ status: "ORDER_STATUS_LIVE", size_matched: "0" }),
        HASH,
      ),
    ).toMatchObject({ status: "live", filledQty: 0 });
  });

  it("treats unusable sizes and prices as unknown, not as proof failures", () => {
    expect(
      polymarketOrderStatusEvidence(order({ size_matched: "abc", price: undefined }), HASH),
    ).toEqual({ orderId: HASH, status: "matched", filledQty: 0, avgPrice: null });
  });
});
