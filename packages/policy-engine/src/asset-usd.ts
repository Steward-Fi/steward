export interface AssetTransfers {
  totalLamports: string;
  tokenTransfers: readonly { mint?: string; amount: string }[];
}

export async function valueAssetTransfers(
  assets: AssetTransfers,
  quote: (raw: string, mint?: string) => Promise<number | null>,
): Promise<number | null> {
  const amounts = new Map<string | undefined, bigint>();
  amounts.set(undefined, BigInt(assets.totalLamports));
  for (const transfer of assets.tokenTransfers) {
    if (!transfer.mint) return null;
    amounts.set(transfer.mint, (amounts.get(transfer.mint) ?? 0n) + BigInt(transfer.amount));
  }
  let total = 0;
  for (const [mint, amount] of amounts) {
    if (amount === 0n) continue;
    const usd = await quote(amount.toString(), mint);
    if (usd === null || !Number.isFinite(usd) || usd <= 0) return null;
    total += usd;
  }
  return Number.isFinite(total) ? total : null;
}
