import {
  and,
  asc,
  eq,
  evmWalletNonceInflight,
  evmWalletNonceOwners,
  evmWalletNonces,
  getDb,
  spendAttempts,
  sql,
  tenants,
} from "@stwd/db";
import type { Address } from "viem";

type PendingNonceReader = (address: Address) => Promise<number>;

const locks = new Map<string, Promise<void>>();

function usesAdvisoryLock(): boolean {
  return process.env.STEWARD_DB_MODE !== "pglite" && process.env.STEWARD_PGLITE_MEMORY !== "true";
}

async function withNonceLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const previous = locks.get(key) ?? Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((resolve) => {
    release = resolve;
  });
  const chained = previous.then(
    () => current,
    () => current,
  );
  locks.set(key, chained);
  await previous;
  try {
    return await fn();
  } finally {
    release();
    if (locks.get(key) === chained) locks.delete(key);
  }
}

type AllocationInput = {
  tenantId: string;
  walletAddress: Address;
  chainId: number;
  getPendingNonce: PendingNonceReader;
  db?: ReturnType<typeof getDb>;
};
export function allocateEvmNonce(input: AllocationInput): Promise<number> {
  return allocate(input, null);
}

// Separate entry point: legacy callers cannot opt in by spreading extra keys.
export function allocateSpendAttemptNonce(
  input: AllocationInput & { attemptId: string },
): Promise<number> {
  return allocate(input, input.attemptId);
}

async function allocate(input: AllocationInput, attemptId: string | null): Promise<number> {
  const walletAddress = input.walletAddress.toLowerCase() as Address;
  const lockKey = `${input.chainId}:${walletAddress}`;

  return withNonceLock(lockKey, async () => {
    const admission =
      attemptId === null
        ? undefined
        : and(
            eq(spendAttempts.tenantId, input.tenantId),
            eq(spendAttempts.id, attemptId),
            eq(spendAttempts.phase, "admitted"),
          );
    // Avoid unnecessary RPC, but never hold a transaction across it. Recheck
    // under lock below because preparation or deletion can win during RPC.
    if (admission) {
      const [row] = await (input.db ?? getDb())
        .select({ id: spendAttempts.id })
        .from(spendAttempts)
        .where(admission);
      if (!row) throw new Error("Nonce allocation requires an admitted spend attempt");
    }
    const pendingNonce = await input.getPendingNonce(walletAddress);
    if (!Number.isSafeInteger(pendingNonce) || pendingNonce < 0) {
      throw new Error("RPC returned an invalid pending nonce");
    }

    return (input.db ?? getDb()).transaction(async (tx) => {
      if (admission) {
        await tx
          .select({ id: tenants.id })
          .from(tenants)
          .where(eq(tenants.id, input.tenantId))
          .for("key share");
        const [admitted] = await tx
          .select({ id: spendAttempts.id })
          .from(spendAttempts)
          .where(admission)
          .for("update");
        if (!admitted) throw new Error("Nonce allocation requires an admitted spend attempt");
      }
      if (usesAdvisoryLock()) {
        await tx.execute(sql`select pg_advisory_xact_lock(hashtext(${`evm-nonce:${lockKey}`}))`);
      }

      const [newClaim] = await tx
        .insert(evmWalletNonceOwners)
        .values({
          tenantId: input.tenantId,
          walletAddress,
          chainId: input.chainId,
        })
        .onConflictDoNothing({
          target: [evmWalletNonceOwners.walletAddress, evmWalletNonceOwners.chainId],
        })
        .returning({ tenantId: evmWalletNonceOwners.tenantId });
      const [existingClaim] = newClaim
        ? [newClaim]
        : await tx
            .select({ tenantId: evmWalletNonceOwners.tenantId })
            .from(evmWalletNonceOwners)
            .where(
              and(
                eq(evmWalletNonceOwners.walletAddress, walletAddress),
                eq(evmWalletNonceOwners.chainId, input.chainId),
              ),
            )
            .limit(1);
      if (existingClaim?.tenantId !== input.tenantId) {
        throw new Error("EVM nonce namespace is not owned by this tenant");
      }

      // Gap recovery: reclaim the lowest previously-dropped nonce that is still
      // at or ahead of the chain's pending nonce. Dropped nonces below the
      // pending nonce are already consumed/replaced on-chain and must not be
      // reused, so they are skipped (the row is harmless and ignored).
      const gap = tx
        .select({ nonce: evmWalletNonceInflight.nonce })
        .from(evmWalletNonceInflight)
        .where(
          and(
            eq(evmWalletNonceInflight.tenantId, input.tenantId),
            eq(evmWalletNonceInflight.walletAddress, walletAddress),
            eq(evmWalletNonceInflight.chainId, input.chainId),
            eq(evmWalletNonceInflight.state, "dropped"),
            sql`${evmWalletNonceInflight.nonce} >= ${pendingNonce}`,
          ),
        )
        .orderBy(asc(evmWalletNonceInflight.nonce))
        .limit(1);

      const [reclaimable] = await (attemptId === null ? gap : gap.for("update"));
      if (reclaimable) {
        await tx
          .update(evmWalletNonceInflight)
          .set({ state: "allocated", attemptId, updatedAt: new Date() })
          .where(
            and(
              eq(evmWalletNonceInflight.tenantId, input.tenantId),
              eq(evmWalletNonceInflight.walletAddress, walletAddress),
              eq(evmWalletNonceInflight.chainId, input.chainId),
              eq(evmWalletNonceInflight.nonce, reclaimable.nonce),
            ),
          );
        return reclaimable.nonce;
      }

      const [row] = await tx
        .select({ nextNonce: evmWalletNonces.nextNonce })
        .from(evmWalletNonces)
        .where(
          and(
            eq(evmWalletNonces.tenantId, input.tenantId),
            eq(evmWalletNonces.walletAddress, walletAddress),
            eq(evmWalletNonces.chainId, input.chainId),
          ),
        )
        .limit(1);

      const nonce = Math.max(row?.nextNonce ?? pendingNonce, pendingNonce);
      await tx
        .insert(evmWalletNonces)
        .values({
          tenantId: input.tenantId,
          walletAddress,
          chainId: input.chainId,
          nextNonce: nonce + 1,
          updatedAt: new Date(),
        })
        .onConflictDoUpdate({
          target: [
            evmWalletNonces.tenantId,
            evmWalletNonces.walletAddress,
            evmWalletNonces.chainId,
          ],
          set: { nextNonce: nonce + 1, updatedAt: new Date() },
        });

      const insert = tx.insert(evmWalletNonceInflight).values({
        tenantId: input.tenantId,
        walletAddress,
        chainId: input.chainId,
        nonce,
        state: "allocated",
        attemptId,
        updatedAt: new Date(),
      });
      // Never relabel a live legacy allocation, even with a stale counter.
      if (attemptId !== null) await insert;
      else
        await insert.onConflictDoUpdate({
          target: [
            evmWalletNonceInflight.tenantId,
            evmWalletNonceInflight.walletAddress,
            evmWalletNonceInflight.chainId,
            evmWalletNonceInflight.nonce,
          ],
          set: { state: "allocated", attemptId: null, updatedAt: new Date() },
        });

      return nonce;
    });
  });
}

/**
 * Mark an allocated-but-failed nonce as reclaimable so the next allocation for
 * the same (wallet, chain) reuses it instead of leaving a permanent hole that
 * wedges the wallet behind a stuck nonce. Best-effort: a failure here must not
 * break the caller's error handling.
 */
export async function markEvmNonceDropped(input: {
  tenantId: string;
  walletAddress: Address;
  chainId: number;
  nonce: number;
  db?: ReturnType<typeof getDb>;
}): Promise<void> {
  const walletAddress = input.walletAddress.toLowerCase() as Address;
  const lockKey = `${input.chainId}:${walletAddress}`;

  await withNonceLock(lockKey, async () => {
    await (input.db ?? getDb()).transaction(async (tx) => {
      if (usesAdvisoryLock()) {
        await tx.execute(sql`select pg_advisory_xact_lock(hashtext(${`evm-nonce:${lockKey}`}))`);
      }
      await tx
        .update(evmWalletNonceInflight)
        .set({ state: "dropped", attemptId: null, updatedAt: new Date() })
        .where(
          and(
            eq(evmWalletNonceInflight.tenantId, input.tenantId),
            eq(evmWalletNonceInflight.walletAddress, walletAddress),
            eq(evmWalletNonceInflight.chainId, input.chainId),
            eq(evmWalletNonceInflight.nonce, input.nonce),
          ),
        );
    });
  });
}

/**
 * Clear an in-flight nonce once its transaction is confirmed/broadcast
 * successfully. Best-effort: a failure here must not break a successful send.
 */
export async function confirmEvmNonce(input: {
  tenantId: string;
  walletAddress: Address;
  chainId: number;
  nonce: number;
  db?: ReturnType<typeof getDb>;
}): Promise<void> {
  const walletAddress = input.walletAddress.toLowerCase() as Address;
  const lockKey = `${input.chainId}:${walletAddress}`;

  await withNonceLock(lockKey, async () => {
    await (input.db ?? getDb()).transaction(async (tx) => {
      if (usesAdvisoryLock()) {
        await tx.execute(sql`select pg_advisory_xact_lock(hashtext(${`evm-nonce:${lockKey}`}))`);
      }
      await tx
        .delete(evmWalletNonceInflight)
        .where(
          and(
            eq(evmWalletNonceInflight.tenantId, input.tenantId),
            eq(evmWalletNonceInflight.walletAddress, walletAddress),
            eq(evmWalletNonceInflight.chainId, input.chainId),
            eq(evmWalletNonceInflight.nonce, input.nonce),
          ),
        );
    });
  });
}
