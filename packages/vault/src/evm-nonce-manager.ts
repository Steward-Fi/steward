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
  db?: Pick<ReturnType<typeof getDb>, "transaction" | "select">;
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

async function allocate(caller: AllocationInput, attemptId: string | null): Promise<number> {
  // Copy before the first await: later caller mutation cannot redirect the slot.
  const input = { ...caller };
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

      // Defense in depth: cooperating reclaimers already serialize under
      // the wallet advisory lock. Pin the selected gap through the update.
      const [reclaimable] = await gap.for("update");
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
      else {
        // ON CONFLICT locks the current row before evaluating setWhere, even
        // if T1 won during the insert. Refuse a stale counter atomically:
        // don't advance past a slot whose owner hasn't resolved it yet.
        const [allocated] = await insert
          .onConflictDoUpdate({
            target: [
              evmWalletNonceInflight.tenantId,
              evmWalletNonceInflight.walletAddress,
              evmWalletNonceInflight.chainId,
              evmWalletNonceInflight.nonce,
            ],
            set: { state: "allocated", attemptId: null, updatedAt: new Date() },
            setWhere: sql`${evmWalletNonceInflight.state} <> 'bound'`,
          })
          .returning({ nonce: evmWalletNonceInflight.nonce });
        if (!allocated) {
          const [owner] = await tx
            .select({ attemptId: evmWalletNonceInflight.attemptId })
            .from(evmWalletNonceInflight)
            .where(nonceKey({ ...input, walletAddress, nonce }));
          throw new EvmNonceAttemptBoundError(owner?.attemptId ?? null);
        }
      }

      return nonce;
    });
  });
}

export class EvmNonceAttemptBoundError extends Error {
  override readonly name = "EvmNonceAttemptBoundError";
  constructor(readonly attemptId: string | null) {
    super("EVM nonce is bound to a spend attempt");
  }
}

type NonceInput = Omit<AllocationInput, "getPendingNonce"> & { nonce: number };

function nonceKey(input: NonceInput) {
  return and(
    eq(evmWalletNonceInflight.tenantId, input.tenantId),
    eq(evmWalletNonceInflight.walletAddress, input.walletAddress.toLowerCase()),
    eq(evmWalletNonceInflight.chainId, input.chainId),
    eq(evmWalletNonceInflight.nonce, input.nonce),
  );
}

async function legacyNonce(
  caller: NonceInput,
  operation: "confirm" | "drop",
  source: "direct" | "reconcile",
): Promise<void> {
  const input = { ...caller };
  const lockKey = `${input.chainId}:${input.walletAddress.toLowerCase()}`;
  await withNonceLock(lockKey, async () => {
    await (input.db ?? getDb()).transaction(async (tx) => {
      if (usesAdvisoryLock()) {
        await tx.execute(sql`select pg_advisory_xact_lock(hashtext(${`evm-nonce:${lockKey}`}))`);
      }
      // T1 doesn't take the advisory lock. Serialize on inflight, without
      // ever reaching back to lock the attempt. Pre-T1 provenance alone
      // isn't a binding: an allocated nonce may still be abandoned.
      const key = nonceKey(input);
      const [row] = await tx
        .select({
          state: evmWalletNonceInflight.state,
          attemptId: evmWalletNonceInflight.attemptId,
        })
        .from(evmWalletNonceInflight)
        .where(key)
        .for("update");
      if (!row) return;
      // Only explicit cleanup may abandon a pre-T1 mint. Chain observations
      // alone must never release an attempt-owned nonce for replacement.
      if (row.state === "bound" || (source === "reconcile" && row.attemptId !== null))
        throw new EvmNonceAttemptBoundError(row.attemptId);
      if (operation === "confirm") await tx.delete(evmWalletNonceInflight).where(key);
      if (operation === "drop")
        await tx
          .update(evmWalletNonceInflight)
          .set({ state: "dropped", attemptId: null, updatedAt: new Date() })
          .where(key);
    });
  });
}

/** Mark a failed allocation reclaimable unless owned by a live attempt. */
export function markEvmNonceDropped(input: NonceInput) {
  return legacyNonce(input, "drop", "direct");
}

/** Clear a confirmed allocation unless owned by a live attempt. */
export function confirmEvmNonce(input: NonceInput) {
  return legacyNonce(input, "confirm", "direct");
}

/** Inspection is advisory. Mutating reconciliation checks ownership under the write lock. */
export async function reconcileLegacyEvmNonce(
  input: NonceInput,
  operation: "confirm" | "drop" | "inspect",
) {
  if (operation !== "inspect") return legacyNonce(input, operation, "reconcile");
  const [row] = await (input.db ?? getDb())
    .select({ state: evmWalletNonceInflight.state, attemptId: evmWalletNonceInflight.attemptId })
    .from(evmWalletNonceInflight)
    .where(nonceKey(input));
  if (row && (row.state === "bound" || row.attemptId !== null))
    throw new EvmNonceAttemptBoundError(row.attemptId);
}
