import {
  type AttemptResult,
  cancelPrepared,
  commitDispatch,
  eq,
  prepare,
  spendAttempts,
  tenants,
} from "@stwd/db";
import { createReplayPGLiteDb } from "@stwd/db/pglite-replay";
import { asBool, asInt, asRecord, asSet, asStr, type ItfTrace, ReplayDivergence } from "./itf";
import { noteReplayStep } from "./replay-diagnostics";

export const ATTEMPT_MUTANTS = [
  "attempt_ignore_version",
  "attempt_ignore_expiry",
  "attempt_cancel_committed",
  "attempt_charge_prepared",
  "attempt_ignore_tenant",
  "attempt_stale_dispatch",
] as const;
export type AttemptMutant = (typeof ATTEMPT_MUTANTS)[number] | "none";
const attemptId = "00000000-0000-4000-8000-000000000001";
const neighbor = "00000000-0000-4000-8000-000000000002";

// Perturb only the writer's SQL on this private PGlite connection. Preserve
// placeholder numbers/types, and leave the observer's SELECT untouched.
function mutate(query: string, mutant: AttemptMutant) {
  if (!query.startsWith('update "spend_attempts"')) return query;
  switch (mutant) {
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
    await db.insert(tenants).values({ id: "A", name: "Attempt", apiKeyHash: "attempt" });
    const admission = {
      tenantId: "A",
      lastActor: "one",
      leaseOwner: "one",
      leaseUntil: new Date("2100-01-01"),
    };
    for (const trace of traces) {
      await db.delete(spendAttempts);
      await db.insert(spendAttempts).values([
        { ...admission, id: attemptId, reservationRef: "first" },
        {
          ...admission,
          id: neighbor,
          reservationRef: "second",
          phase: "prepared",
          version: 1,
          nonceOwner: neighbor,
          signedHash: "other",
        },
      ]);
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
          attemptId,
          tenantId: asBool(v.foreign, "foreign") ? "B" : "A",
          actor: proof === "lease" ? "two" : "one",
          expectedVersion: asInt(v.expected, "expected"),
        };
        const divergence = (why: string) =>
          new ReplayDivergence(
            `[spend_attempt] divergence in ${trace.source} at state ${state.index} (${op}): ${why}`,
          );
        let result: AttemptResult;
        try {
          if (op === "T1")
            result = await prepare(db, {
              ...input,
              expectedPhase: "admitted",
              noHandoff: proof !== "handoff",
              reservationRef: proof === "invalid" ? "second" : "first",
              nonceOwner: proof === "nonce" ? neighbor : attemptId,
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
          else throw new Error("unexpected attempt command");
        } catch (error) {
          // These two illegal writes must never even be attempted. Only the
          // precise shape constraint is a semantic rejection, not arbitrary SQL errors.
          if (
            error instanceof Error &&
            (error.cause as { constraint?: string })?.constraint === "spend_attempt_shape"
          )
            throw divergence("illegal attempt shape");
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
        const rows = await db.select().from(spendAttempts);
        const other = rows.find((r) => r.id === neighbor);
        if (
          rows.length !== 2 ||
          other?.reservationRef !== "second" ||
          other.nonceOwner !== neighbor ||
          other.phase !== "prepared" ||
          other.version !== 1 ||
          other.signedHash !== "other"
        )
          throw divergence("neighbor");
        for (const [key, row] of [
          ["seen", result.row],
          ["row", rows.find((r) => r.id === attemptId)],
        ] as const) {
          const model = asRecord(v[key], key);
          if (model.phase === "missing" && row === null) continue;
          if (
            !row ||
            row.id !== attemptId ||
            row.tenantId !== "A" ||
            row.phase !== model.phase ||
            row.version !== model.version ||
            row.dispatchOwner !== (model.owner === 1 ? "one" : null) ||
            row.chargeId !== (model.charged ? attemptId : null) ||
            row.signedHash !== (model.phase === "admitted" ? null : "bound") ||
            row.reservationRef !==
              (asSet(v.reservations, "reservations").has(1) ? "first" : null) ||
            row.nonceOwner !== (asSet(v.nonceMarkers, "nonceMarkers").has(1) ? attemptId : null)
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
