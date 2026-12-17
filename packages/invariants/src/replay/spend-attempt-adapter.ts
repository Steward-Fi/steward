import {
  type AttemptResult,
  acknowledgeDispatch,
  agents,
  cancelPrepared,
  commitDispatch,
  eq,
  evmWalletNonceOwners,
  evmWalletNonces,
  type getDb,
  hasSpendAttemptLink,
  evmWalletNonceInflight as inflight,
  prepare,
  type ReceiptResult,
  reconcileReceipt,
  spendAttempts,
  tenants,
  transactions,
} from "@stwd/db";
import { createReplayPGLiteDb } from "@stwd/db/pglite-replay";
import {
  allocateSpendAttemptNonce,
  confirmEvmNonce,
  EvmNonceAttemptBoundError,
  markEvmNonceDropped,
} from "@stwd/vault/src/evm-nonce-manager";
import {
  asBool,
  asInt,
  asMap,
  asRecord,
  asSet,
  asStr,
  type ItfTrace,
  ReplayDivergence,
} from "./itf";
import { noteReplayStep } from "./replay-diagnostics";

export const ATTEMPT_MUTANTS = [
  "attempt_ignore_link",
  "attempt_ignore_version",
  "attempt_ignore_expiry",
  "attempt_cancel_committed",
  "attempt_charge_prepared",
  "attempt_ignore_tenant",
  "attempt_stale_dispatch",
  "attempt_duplicate_nonce",
  "attempt_ignore_provenance",
  "attempt_reclaim_committed",
  "attempt_release_neighbor",
  "attempt_ignore_bound",
  "attempt_global_ack",
  "attempt_early_ack",
  "attempt_foreign_ack",
  "attempt_duplicate_ack",
  "attempt_ack_charge",
  "attempt_cancel_ack",
  "attempt_shallow_receipt",
  "attempt_foreign_receipt",
  "attempt_settled_flip",
  "attempt_duplicate_receipt",
  "attempt_receipt_charge",
  "attempt_receipt_release",
  "attempt_global_receipt",
  "attempt_ignore_receipt_height",
  "attempt_ignore_receipt_hash",
  "attempt_legacy_drop_bindable",
] as const;
export type AttemptMutant = (typeof ATTEMPT_MUTANTS)[number] | "none";
const attemptId = "00000000-0000-4000-8000-000000000001";
const neighbor = "00000000-0000-4000-8000-000000000002";

const rival = "00000000-0000-4000-8000-000000000003";
const walletAddress = `0x${"a".repeat(40)}` as const;
const foreignWallet = `0x${"b".repeat(40)}`;
const slot = { tenantId: "A", walletAddress, chainId: 1, nonce: 7 };

// Perturb only the writer's SQL on this private PGlite connection. Preserve
// placeholder numbers/types, and leave the observer's SELECT untouched.
function mutate(query: string, mutant: AttemptMutant, value?: unknown) {
  if (mutant === "attempt_ignore_link" && query.startsWith('select "tx_id" from "spend_attempts"'))
    return `${query} AND false`;
  // Make only the locked helper read see an unbound allocation.
  if (
    mutant === "attempt_ignore_bound" &&
    query.startsWith('select "state", "attempt_id" from "evm_wallet_nonce_inflight"') &&
    query.endsWith("for update")
  )
    return query.replace('"state"', "'allocated' AS state");
  if (mutant === "attempt_ignore_tenant" && query.startsWith('update "evm_wallet_nonce_inflight"'))
    return query.replace(
      /"evm_wallet_nonce_inflight"\."tenant_id" = (\$\d+)/,
      "$1::text IS NOT NULL",
    );
  if (
    mutant === "attempt_release_neighbor" &&
    value === "dropped" &&
    query.startsWith('update "evm_wallet_nonce_inflight"')
  )
    return query.replace(/"nonce" = (\$\d+)/, '"nonce" = ($1::bigint + 1)');
  // Legacy drop's UPDATE is keyed by the slot alone (T3 also fences on state):
  // keep state and provenance so an abandoned pre-T1 mint stays bindable.
  if (
    mutant === "attempt_legacy_drop_bindable" &&
    value === "dropped" &&
    query.startsWith('update "evm_wallet_nonce_inflight" set "state" = $1, "attempt_id" = $2') &&
    !query.includes('"evm_wallet_nonce_inflight"."state" =')
  )
    return query.replace(
      '"state" = $1, "attempt_id" = $2',
      '"state" = COALESCE(NULLIF($1::text, $1::text), "state"), "attempt_id" = COALESCE($2::uuid, "attempt_id")',
    );
  // The duplicate classifier compares receipt identity in SQL after a settle.
  if (
    mutant === "attempt_ignore_receipt_height" &&
    query.startsWith('select "id" from "spend_attempts"')
  )
    return query.replace(
      /"spend_attempts"\."receipt_block_number" = (\$\d+)/,
      "$1::bigint IS NOT NULL",
    );
  if (
    mutant === "attempt_ignore_receipt_hash" &&
    query.startsWith('select "id" from "spend_attempts"')
  )
    return query.replace(
      /"spend_attempts"\."receipt_block_hash" = (\$\d+)/,
      "$1::text IS NOT NULL",
    );
  if (
    !query.startsWith('update "spend_attempts"') &&
    !(mutant === "attempt_ignore_tenant" && query.endsWith("for update"))
  )
    return query;
  const ack = query.includes(', "ack_key" =');
  const receipt = query.includes(', "receipt_event_key" =');
  switch (mutant) {
    case "attempt_shallow_receipt":
      return receipt
        ? query.replace(/::integer >= (\$\d+)::integer/, "::integer >= 0 + 0 * $1::integer")
        : query;
    case "attempt_foreign_receipt":
      return receipt
        ? query.replace(/"spend_attempts"\."signed_hash" = (\$\d+)/, "$1::text IS NOT NULL")
        : query;
    case "attempt_settled_flip":
      return receipt
        ? query.replace(
            /"spend_attempts"\."phase" in \((\$\d+), (\$\d+)\)/,
            `"spend_attempts"."phase" in ($1, $2, 'confirmed', 'reverted')`,
          )
        : query;
    case "attempt_duplicate_receipt":
      // Rewrite a settled row when the same receipt key arrives again.
      return receipt
        ? query.replace(
            /("spend_attempts"\."phase" in \(\$\d+, \$\d+\))/,
            '($1 OR "spend_attempts"."receipt_event_key" = $$3)',
          )
        : query;
    case "attempt_receipt_charge":
      return receipt ? query.replace(" set ", ' set "charge_id" = NULL, ') : query;
    case "attempt_receipt_release":
      return receipt
        ? query.replace(
            " set ",
            ' set "nonce_owner" = NULL, "wallet_address" = NULL, "chain_id" = NULL, "nonce" = NULL, ',
          )
        : query;
    case "attempt_early_ack":
    case "attempt_duplicate_ack":
    case "attempt_cancel_ack": {
      const cancel = mutant === "attempt_cancel_ack";
      if (!(cancel ? query.includes(', "reservation_ref" =') : ack)) return query;
      const extra = mutant === "attempt_early_ack" ? "prepared" : "acknowledged";
      return query.replace(
        /"spend_attempts"\."phase" = (\$\d+)/,
        `("spend_attempts"."phase" IN ($1,'${extra}'))`,
      );
    }
    case "attempt_foreign_ack":
      return ack
        ? query.replace(/"spend_attempts"\."signed_hash" = (\$\d+)/, "$1::text IS NOT NULL")
        : query;
    case "attempt_ack_charge":
      return ack ? query.replace(" set ", ' set "charge_id" = NULL, ') : query;
    case "attempt_ignore_expiry":
      return query.replace("locked.lease_until > clock_timestamp()", "true");
    case "attempt_ignore_version":
      return query.replace(/"spend_attempts"\."version" = (\$\d+)/, "$1::integer IS NOT NULL");
    case "attempt_ignore_tenant":
      return query.replace(/"spend_attempts"\."tenant_id" = (\$\d+)/, "$1::text IS NOT NULL");
    case "attempt_cancel_committed":
      return query.includes(', "reservation_ref" =')
        ? query.replace(
            /"spend_attempts"\."phase" = (\$\d+)/,
            `("spend_attempts"."phase" IN ($1,'dispatch_committed'))`,
          )
        : query;
    case "attempt_charge_prepared":
      return query.includes('"signed_hash" =') && !query.includes('"dispatch_owner" =')
        ? query.replace(" set ", ' set "charge_id" = "id", ')
        : query;
    default:
      return query;
  }
}

export async function replaySpendAttempt(traces: readonly ItfTrace[], mutant: AttemptMutant) {
  const { db, client } = await createReplayPGLiteDb();
  const outcomes: Record<string, number> = {};
  let steps = 0;
  try {
    const query = client.query.bind(client);
    if (mutant !== "none")
      client.query = (text, params, opts) => query(mutate(text, mutant), params, opts);
    const transaction = client.transaction.bind(client);
    if (mutant !== "none")
      client.transaction = (callback) =>
        transaction(async (tx) => {
          const original = tx.query.bind(tx);
          tx.query = (text, params, opts) =>
            original(mutate(text, mutant, params?.[0]), params, opts);
          return callback(tx);
        });
    if (mutant === "attempt_global_receipt")
      await client.exec(`DROP INDEX spend_attempt_receipt_key;
        CREATE UNIQUE INDEX spend_attempt_receipt_key ON spend_attempts(receipt_event_key)`);
    if (mutant === "attempt_global_ack")
      await client.exec(`DROP INDEX spend_attempt_ack_key;
        CREATE UNIQUE INDEX spend_attempt_ack_key ON spend_attempts(ack_key)`);
    if (mutant === "attempt_ignore_provenance")
      await client.exec(`
      CREATE UNIQUE INDEX mutant_slot ON evm_wallet_nonce_inflight(tenant_id,wallet_address,chain_id,nonce,state);
      ALTER TABLE spend_attempts DROP CONSTRAINT spend_attempt_inflight;
      ALTER TABLE spend_attempts ADD CONSTRAINT spend_attempt_inflight FOREIGN KEY
        (tenant_id,wallet_address,chain_id,nonce,binding_state)
        REFERENCES evm_wallet_nonce_inflight(tenant_id,wallet_address,chain_id,nonce,state)`);
    if (mutant === "attempt_duplicate_nonce")
      await client.exec("DROP INDEX spend_attempt_live_nonce");
    await db.insert(tenants).values(["A", "B"].map((id) => ({ id, name: id, apiKeyHash: id })));
    const link = { agentId: "agent", txId: "tx" };
    await db.insert(agents).values({ id: link.agentId, tenantId: "A", name: "one", walletAddress });
    await db.insert(transactions).values({
      id: link.txId,
      agentId: link.agentId,
      status: "signed",
      chainId: 1,
      toAddress: walletAddress,
      value: "1",
    });
    await db.insert(evmWalletNonceOwners).values([
      { tenantId: "A", walletAddress, chainId: 1 },
      { tenantId: "B", walletAddress: foreignWallet, chainId: 1 },
    ]);
    const admission = {
      tenantId: "A",
      lastActor: "one",
      leaseOwner: "one",
      leaseUntil: new Date("2100-01-01"),
    };
    const allocate = (id: string) =>
      allocateSpendAttemptNonce({
        db: db as unknown as ReturnType<typeof getDb>,
        attemptId: id,
        tenantId: "A",
        walletAddress,
        chainId: 1,
        getPendingNonce: async () => 7,
      });
    // A consumed provider-3/key-3; B's provider-1/key-1 must not fence A.
    // Both are settled with receipt keys 3 (A) and 1 (B) for the same reason.
    const reserved = [
      { id: "00000000-0000-4000-8000-000000000004", tenantId: "A", walletAddress, ackKey: "3" },
      {
        id: "00000000-0000-4000-8000-000000000005",
        tenantId: "B",
        walletAddress: foreignWallet,
        ackKey: "1",
      },
    ];
    for (const trace of traces) {
      await db.delete(spendAttempts);
      await db.update(transactions).set({ txHash: "bound" });
      await db.delete(inflight);
      await db.delete(evmWalletNonces);
      await db.insert(inflight).values([
        ...reserved.map(({ tenantId, walletAddress, id }) => ({
          ...slot,
          tenantId,
          walletAddress,
          nonce: 10,
          state: "bound",
          attemptId: id,
        })),
        { ...slot, nonce: 9 },
        { ...slot, nonce: 8, state: "bound", attemptId: neighbor },
        { ...slot, tenantId: "B", walletAddress: foreignWallet },
      ]);
      await db.insert(spendAttempts).values([
        ...reserved.map((r) => ({
          ...admission,
          ...slot,
          ...r,
          nonce: 10,
          reservationRef: r.id,
          phase: "confirmed" as const,
          version: 4,
          receiptEventKey: r.ackKey,
          receiptBlockNumber: 1,
          receiptBlockHash: "0x1",
          receiptDepth: 12,
          receiptStatus: "success",
          receiptObservedAt: new Date(0),
          nonceOwner: r.id,
          signedHash: "reserved",
          dispatchOwner: "one",
          chargeId: r.id,
          ackProvider: `provider-${r.ackKey}`,
          ackObservedAt: new Date(0),
        })),
        { ...admission, id: rival, reservationRef: "third" },
        { ...admission, id: attemptId, reservationRef: "first" },
        {
          ...admission,
          id: neighbor,
          reservationRef: "second",
          phase: "prepared",
          version: 1,
          ...slot,
          nonce: 8,
          nonceOwner: neighbor,
          signedHash: "other",
        },
      ]);
      if ((await allocate(attemptId)) !== slot.nonce)
        throw new ReplayDivergence("[spend_attempt] wrong initial nonce");
      let observed: number | undefined;
      let settledAt: number | undefined;
      let snapshot: AttemptResult | undefined;
      for (const state of trace.states.slice(1)) {
        noteReplayStep("spend_attempt", trace, state);
        const v = state.vars;
        const op = asStr(v.command, "command");
        const proof = asStr(v.evidence, "evidence");
        // Simulate the deadline passing without sleeping or changing the CAS version.
        if (proof === "expired")
          await db
            .update(spendAttempts)
            .set({ leaseUntil: new Date(0) })
            .where(eq(spendAttempts.id, attemptId));
        const input = {
          attemptId: op === "race" ? rival : attemptId,
          tenantId: asBool(v.foreign, "foreign") ? "B" : "A",
          actor: proof === "lease" ? "two" : "one",
          expectedVersion: asInt(v.expected, "expected"),
        };
        const divergence = (why: string) =>
          new ReplayDivergence(
            `[spend_attempt] divergence in ${trace.source} at state ${state.index} (${op}): ${why}`,
          );
        let result:
          | AttemptResult
          | ReceiptResult
          | {
              status: "moved" | "attempt_bound" | "linked" | "replaced";
              row: NonNullable<AttemptResult["row"]>;
            };
        try {
          if (op === "relabel") {
            result = await db.transaction(async (tx) => {
              await tx
                .select()
                .from(transactions)
                .where(eq(transactions.id, link.txId))
                .for("update");
              const blocked = await hasSpendAttemptLink(tx, "A", link.agentId, link.txId);
              if (!blocked)
                await tx
                  .update(transactions)
                  .set({ txHash: "other" })
                  .where(eq(transactions.id, link.txId));
              return {
                status: blocked ? ("linked" as const) : ("replaced" as const),
                row: (
                  await tx.select().from(spendAttempts).where(eq(spendAttempts.id, attemptId))
                )[0]!,
              };
            });
          } else if (op === "legacyConfirm" || op === "legacyDrop") {
            const helper = op === "legacyConfirm" ? confirmEvmNonce : markEvmNonceDropped;
            const owner = asInt(v.priorMint, "priorMint") === 1 ? attemptId : rival;
            let status: "moved" | "attempt_bound" = "moved";
            try {
              await helper({ ...slot, db: db as unknown as ReturnType<typeof getDb> });
            } catch (error) {
              if (!(error instanceof EvmNonceAttemptBoundError)) {
                if (
                  error instanceof Error &&
                  (error.cause as { constraint?: string })?.constraint === "spend_attempt_inflight"
                )
                  throw divergence("legacy writer reached the FK instead of refusing");
                throw error;
              }
              status = "attempt_bound";
              if (error.attemptId !== owner) throw divergence("wrong binding owner");
            }
            result = {
              status,
              row: (
                await db.select().from(spendAttempts).where(eq(spendAttempts.id, attemptId))
              )[0]!,
            };
          } else if (op === "drop" || op === "reclaim") {
            const committed = asRecord(v.row, "row").phase === "dispatch_committed";
            if (mutant === "attempt_reclaim_committed" && committed && op === "drop")
              await client.exec(
                "ALTER TABLE spend_attempts DROP CONSTRAINT spend_attempt_inflight",
              );
            // Probe just this slot. A normal allocation with no gap would
            // advance the counter, which is not a reclaim of the modeled slot.
            const target = `WHERE tenant_id='A' AND wallet_address=$1 AND chain_id=1 AND nonce=7`;
            let moved = false;
            if (op === "reclaim") {
              const gap = await client.query(
                `SELECT nonce FROM evm_wallet_nonce_inflight ${target} AND state='dropped'`,
                [walletAddress],
              );
              if (gap.rows.length) moved = (await allocate(rival)) === slot.nonce;
            } else {
              const changed = await client
                .query(
                  `UPDATE evm_wallet_nonce_inflight SET state='dropped',attempt_id=NULL ${target} AND state<>'dropped' RETURNING nonce`,
                  [walletAddress],
                )
                .catch((error) => {
                  if (error.code === "23503" && error.constraint === "spend_attempt_inflight")
                    return { rows: [] };
                  throw error;
                });
              moved = changed.rows.length === 1;
            }
            if (moved !== (v.result === "moved")) throw divergence("allocator move");
            result = {
              ...(moved
                ? { status: "moved" as const }
                : { status: "conflict" as const, reason: "nonce_unavailable" as const }),
              row: (
                await db.select().from(spendAttempts).where(eq(spendAttempts.id, attemptId))
              )[0]!,
            };
          } else if (op === "T1" || op === "race")
            result = await prepare(db, {
              ...input,
              ...(op === "T1" ? link : {}),
              expectedPhase: "admitted",
              noHandoff: proof !== "handoff",
              reservationRef: op === "race" ? "third" : proof === "invalid" ? "second" : "first",
              walletAddress: proof === "cross" ? foreignWallet : walletAddress,
              chainId: 1,
              nonce: proof === "nonce" ? -1 : proof === "legacy" ? 9 : 7,
              signedHash: "bound",
            });
          else if (op === "T2")
            result = await commitDispatch(db, {
              ...input,
              expectedPhase: "prepared",
              signedHash: proof === "invalid" ? "other" : "bound",
            });
          else if (op === "T3")
            result = await cancelPrepared(db, {
              ...input,
              expectedPhase: "prepared",
              noHandoff: proof === "ok",
            });
          else if (op === "T4") {
            const adapter = proof === "second" ? "2" : proof === "taken" ? "3" : "1";
            result = await acknowledgeDispatch(db, {
              ...input,
              actor: `adapter-${adapter}`,
              ackKey: adapter,
              provider: proof === "invalid" ? " " : `provider-${adapter}`,
              lineageHash: proof === "unknown" ? "other" : "bound",
            });
          } else if (op === "T5") {
            const known = [
              "ok",
              "revert",
              "fork",
              "reorg",
              "rehash",
              "taken",
              "invalid",
              "shallow",
              "unknown",
            ];
            if (!known.includes(proof)) throw new Error(`unexpected receipt proof ${proof}`);
            const key =
              proof === "fork" ? "2" : proof === "taken" ? "3" : proof === "invalid" ? " " : "1";
            const block = proof === "fork" || proof === "reorg" ? 2 : 1;
            const hash = proof === "fork" || proof === "rehash" ? 2 : 1;
            result = await reconcileReceipt(db, {
              ...input,
              actor: "reconciler",
              lineageHash: proof === "unknown" ? "other" : "bound",
              requiredDepth: 12,
              receipt: {
                eventKey: key,
                blockNumber: block,
                blockHash: `0x${hash}`,
                depth: proof === "shallow" ? 11 : 12,
                status: proof === "revert" ? "reverted" : "success",
              },
            });
          } else throw new Error("unexpected attempt command");
        } catch (error) {
          // These illegal writes must never even be attempted. Only the
          // precise shape constraint is a semantic rejection, not arbitrary SQL errors.
          const constraint =
            error instanceof Error
              ? (error.cause as { constraint?: string })?.constraint
              : undefined;
          if (constraint === "spend_attempt_shape") throw divergence("illegal attempt shape");
          if (constraint === "spend_attempt_settled_immutable")
            throw divergence("rewrote a settled attempt");
          if (
            mutant === "attempt_release_neighbor" &&
            op === "T3" &&
            error instanceof Error &&
            (error.cause as { constraint?: string })?.constraint === "spend_attempt_inflight"
          )
            throw divergence("released neighbor");
          throw error;
        }
        // Mutate the caller seam: reuse the successful preparation snapshot
        // as dispatch authority instead of propagating the winning conflict.
        if (op === "T1" && result.status === "won") snapshot = result;
        if (
          mutant === "attempt_stale_dispatch" &&
          op === "T2" &&
          result.status === "conflict" &&
          snapshot
        )
          result = snapshot;
        const permit = op === "T2" && result.status === "won";
        const reason = result.status === "conflict" ? result.reason : "none";
        if (result.status !== v.result || permit !== v.permit || reason !== v.reason)
          throw divergence(`result ${result.status}, reason ${reason}, dispatch ${permit}`);
        const [legacyTx] = await db.select().from(transactions);
        if (legacyTx?.txHash !== (asInt(v.txHash, "txHash") === 1 ? "bound" : "other"))
          throw divergence("legacy tx hash");
        const allRows = await db.select().from(spendAttempts);
        for (const fixture of reserved) {
          if (allRows.find((r) => r.id === fixture.id)?.ackKey !== fixture.ackKey)
            throw divergence("reserved ACK");
        }
        const rows = allRows.filter((r) => !reserved.some((f) => f.id === r.id));
        const other = rows.find((r) => r.id === neighbor);
        if (
          rows.length !== 3 ||
          other?.nonce !== 8 ||
          other.walletAddress !== walletAddress ||
          other.chainId !== 1 ||
          other?.reservationRef !== "second" ||
          other.nonceOwner !== neighbor ||
          other.phase !== "prepared" ||
          other.version !== 1 ||
          other.signedHash !== "other"
        )
          throw divergence("neighbor");
        const allocations = (await db.select().from(inflight)).filter(
          (r) => !reserved.some((f) => f.id === r.attemptId),
        );
        const allocator = asMap(v.allocator, "allocator");
        if (
          allocations.length !==
          [...allocator.values()].filter((state) => state !== "absent").length
        )
          throw divergence("inflight count");
        const minted = [null, attemptId, neighbor, rival][asInt(v.mintedFor, "mintedFor")];
        for (const [k, state] of allocator) {
          if (state === "absent") continue;
          const key = asRecord(k, "key");
          const owner =
            key.wallet !== "a" || key.nonce === 9 ? null : key.nonce === 8 ? neighbor : minted;
          if (
            !allocations.some(
              (r) =>
                r.tenantId === (key.wallet === "a" ? "A" : "B") &&
                r.walletAddress === (key.wallet === "a" ? walletAddress : foreignWallet) &&
                r.chainId === key.chain &&
                r.nonce === key.nonce &&
                r.attemptId === owner &&
                r.state === state,
            )
          )
            throw divergence("allocator state");
        }
        const claims = asMap(v.claims, "claims");
        const winner = reason === "nonce_taken" ? minted : input.attemptId;
        for (const [key, row, id] of [
          ["seen", result.row, winner],
          ["row", rows.find((r) => r.id === attemptId), attemptId],
          ["rival", rows.find((r) => r.id === rival), rival],
        ] as const) {
          const model = asRecord(v[key], key);
          if (model.phase === "missing" && row === null) continue;
          const ack = id === attemptId ? asInt(v.ackKey, "ackKey") : 0;
          if (ack && observed === undefined) observed = row?.ackObservedAt?.getTime();
          const settled = model.phase === "confirmed" || model.phase === "reverted";
          if (
            row &&
            (row.ackKey !== (ack ? String(ack) : null) ||
              row.ackProvider !== (ack ? `provider-${ack}` : null) ||
              (ack
                ? !observed ||
                  row.ackObservedAt?.getTime() !== observed ||
                  row.lastActor !== (settled ? "reconciler" : `adapter-${ack}`)
                : row.ackObservedAt !== null))
          )
            throw divergence("ACK evidence");
          const rc = asRecord(v.receipt, "receipt");
          const rk = settled ? asInt(rc.key, "receipt.key") : 0;
          const block = settled ? asInt(rc.block, "receipt.block") : 0;
          const hash = settled ? asInt(rc.blockHash, "receipt.blockHash") : 0;
          if (rk && settledAt === undefined) settledAt = row?.receiptObservedAt?.getTime();
          if (
            row &&
            (row.receiptEventKey !== (rk ? String(rk) : null) ||
              row.receiptBlockNumber !== (rk ? block : null) ||
              row.receiptBlockHash !== (rk ? `0x${hash}` : null) ||
              row.receiptDepth !== (rk ? 12 : null) ||
              row.receiptStatus !==
                (rk ? (asBool(rc.ok, "receipt.ok") ? "success" : "reverted") : null) ||
              (rk
                ? !settledAt ||
                  row.receiptObservedAt?.getTime() !== settledAt ||
                  row.lastActor !== "reconciler"
                : row.receiptObservedAt !== null))
          )
            throw divergence("receipt evidence");
          const bound = claims.has(id === rival ? 3 : 1);
          if (
            !row ||
            row.id !== id ||
            row.txId !== (id === attemptId && model.phase !== "admitted" ? link.txId : null) ||
            row.agentId !==
              (id === attemptId && model.phase !== "admitted" ? link.agentId : null) ||
            row.tenantId !== "A" ||
            row.phase !== model.phase ||
            row.version !== model.version ||
            row.dispatchOwner !== (model.owner === 1 ? "one" : null) ||
            row.chargeId !== (model.charged ? id : null) ||
            row.signedHash !== (model.phase === "admitted" ? null : "bound") ||
            row.reservationRef !==
              (id === rival
                ? "third"
                : asSet(v.reservations, "reservations").has(1)
                  ? "first"
                  : null) ||
            row.nonceOwner !== (bound ? id : null) ||
            row.nonce !== (bound ? 7 : null) ||
            row.chainId !== (bound ? 1 : null) ||
            row.walletAddress !== (bound ? walletAddress : null)
          )
            throw divergence(key);
        }
        steps++;
        const outcome = `${op}:${result.status}`;
        outcomes[outcome] = (outcomes[outcome] ?? 0) + 1;
      }
    }
    return { steps, outcomes };
  } finally {
    await client.close();
  }
}
