import { expect, test } from "bun:test";
import { valueAssetTransfers } from "../asset-usd";

test("sums native and repeated mint amounts only after per-asset conversion", async () => {
  const assets = {
    totalLamports: "1000000000",
    tokenTransfers: [
      { mint: "alpha", amount: "500000" },
      { mint: "alpha", amount: "500000" },
      { mint: "beta", amount: "100" },
    ],
  };
  const quote = async (raw: string, mint?: string) =>
    Number(raw) / (mint === "alpha" ? 1e6 : mint === "beta" ? 100 : 1e9);
  expect(await valueAssetTransfers(assets, quote)).toBe(3);
  expect(await valueAssetTransfers(assets, async () => null)).toBeNull();
  expect(
    await valueAssetTransfers({ ...assets, tokenTransfers: [{ amount: "1" }] }, quote),
  ).toBeNull();
});
