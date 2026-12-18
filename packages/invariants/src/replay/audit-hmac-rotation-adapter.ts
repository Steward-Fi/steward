/**
 * `audit_hmac_rotation.qnt` -> the real audit chain writer (`writeAuditEvent`)
 * and verifier (`verifyAuditChain`) on in-memory PGlite. Model key 1 is the
 * legacy STEWARD_AUDIT_HMAC_KEY; keys 2 and 3 are keyring kids. Every operator
 * step rewrites STEWARD_AUDIT_HMAC_KEY / _KEYS / _ACTIVE_KID to the model ring.
 * Appends must store the model's kid and link to the model's predecessor MAC;
 * a model kid 0 row is an old-code replica write (NULL kid, unbound preimage),
 * emulated here because current code always records a kid. Tamper steps make
 * the stored rows equal the model `chain` (rows keep their MACs; relabel, edit,
 * truncate, and swap with renumbering). Verify verdicts must match exactly.
 * Keys are generated per run and never logged.
 */
import { randomBytes } from "node:crypto";
import {
  __setAuditHmacFaultForTests,
  type AuditHmacFault,
  auditHmacKeyFor,
  closeDb,
  computeAuditRowHmac,
  getDb,
  writeAuditEvent,
} from "@stwd/db";
import { setPGLiteOverride } from "@stwd/db/pglite";
import { createReplayPGLiteDb } from "@stwd/db/pglite-replay";
import { sql } from "drizzle-orm";
import {
  asInt,
  asMap,
  asRecord,
  asStr,
  type ItfTrace,
  type ItfValue,
  ReplayDivergence,
} from "./itf";
import { noteReplayStep } from "./replay-diagnostics";

export const AUDIT_HMAC_MUTANTS = [
  "audit_hmac_unbound_kid",
  "audit_hmac_accept_unknown_kid",
  "audit_hmac_sign_verify_only",
  "audit_hmac_unlinked_rotation",
] as const;
export type AuditHmacMutant = (typeof AUDIT_HMAC_MUTANTS)[number];

const FAULTS: Record<AuditHmacMutant, AuditHmacFault> = {
  audit_hmac_unbound_kid: "unbound_kid",
  audit_hmac_accept_unknown_kid: "accept_unknown_kid",
  audit_hmac_sign_verify_only: "sign_verify_only",
  audit_hmac_unlinked_rotation: "unlinked_rotation",
};
const ENV_KEYS = [
  "STEWARD_AUDIT_HMAC_KEY",
  "STEWARD_AUDIT_HMAC_KEYS",
  "STEWARD_AUDIT_HMAC_ACTIVE_KID",
  "STEWARD_PGLITE_MEMORY",
] as const;
const ZERO = "00".repeat(32);
const kidName = (k: number) => (k === 0 ? null : k === 1 ? "legacy" : `k${String(k)}`);
const actionOf = (body: number) => `audit.replay.b${String(body)}`;

interface StoredRow {
  seq: number;
  prev: string;
  hmac: string;
  kid: string | null;
  action: string;
  createdAt: string;
}

function hex(v: unknown): string {
  if (typeof v === "string") return v.startsWith("\\x") ? v.slice(2) : v;
  return Buffer.from(v as Uint8Array).toString("hex");
}

function rows<T>(r: unknown): T[] {
  return Array.isArray(r) ? (r as T[]) : ((r as { rows?: T[] }).rows ?? []);
}

function configure(ring: Map<ItfValue, ItfValue>, keys: Map<number, string>) {
  const state = (k: number) => asStr(ring.get(k), "ring state");
  if (state(1) === "absent") delete process.env.STEWARD_AUDIT_HMAC_KEY;
  else process.env.STEWARD_AUDIT_HMAC_KEY = keys.get(1);
  const entries = [2, 3]
    .filter((k) => state(k) !== "absent")
    .map((k) => ({ kid: kidName(k), key: keys.get(k), state: state(k) }));
  const active = [1, 2, 3].find((k) => state(k) === "active") ?? 1;
  if (entries.length === 0) {
    delete process.env.STEWARD_AUDIT_HMAC_KEYS;
    delete process.env.STEWARD_AUDIT_HMAC_ACTIVE_KID;
  } else {
    process.env.STEWARD_AUDIT_HMAC_KEYS = JSON.stringify(entries);
    process.env.STEWARD_AUDIT_HMAC_ACTIVE_KID = kidName(active) ?? "legacy";
  }
}

async function readChain(tenant: string): Promise<StoredRow[]> {
  const got = rows<Record<string, unknown>>(
    await getDb().execute(
      sql`SELECT seq, prev_hash, hmac, hmac_kid, action, created_at FROM audit_events
          WHERE tenant_id = ${tenant} ORDER BY seq ASC`,
    ),
  );
  return got.map((r) => ({
    seq: Number(r.seq),
    prev: hex(r.prev_hash),
    hmac: hex(r.hmac),
    kid: (r.hmac_kid as string | null) ?? null,
    action: String(r.action),
    createdAt: new Date(r.created_at as string).toISOString(),
  }));
}

/** An old-code replica: NULL kid, legacy key, original preimage. */
async function legacyWrite(tenant: string, body: number) {
  const key = auditHmacKeyFor(null);
  if (!key) throw new Error("legacy append without a legacy key");
  const db = getDb();
  const head = (await readChain(tenant)).at(-1);
  const seq = (head?.seq ?? 0) + 1;
  const prev = Buffer.from(head?.hmac ?? ZERO, "hex");
  const createdAt = new Date().toISOString();
  const fields = {
    tenant_id: tenant,
    seq,
    actor_type: "system",
    actor_id: null,
    action: actionOf(body),
    resource_type: null,
    resource_id: null,
    metadata: {},
    ip_address: null,
    user_agent: null,
    request_id: null,
    created_at: createdAt,
  };
  const mac = computeAuditRowHmac(key, new Uint8Array(prev), fields, null);
  await db.execute(sql`INSERT INTO audit_events (tenant_id, seq, prev_hash, hmac, actor_type, action, created_at)
    VALUES (${tenant}, ${seq}, ${new Uint8Array(prev)}, ${mac}, 'system', ${actionOf(body)}, ${createdAt}::timestamptz)`);
  await db.execute(sql`INSERT INTO audit_chain_heads (tenant_id, expected_seq, expected_count, head_hmac)
    VALUES (${tenant}, ${seq}, 1, ${mac})
    ON CONFLICT (tenant_id) DO UPDATE SET expected_seq = ${seq},
      expected_count = audit_chain_heads.expected_count + 1, head_hmac = ${mac}`);
}

export async function replayAuditHmacRotation(
  traces: readonly ItfTrace[],
  mutant: AuditHmacMutant | "none",
) {
  const saved = new Map(ENV_KEYS.map((k) => [k, process.env[k]]));
  const keys = new Map([1, 2, 3].map((k) => [k, randomBytes(32).toString("hex")]));
  const outcomes: Record<string, number> = {};
  const bump = (k: string) => {
    outcomes[k] = (outcomes[k] ?? 0) + 1;
  };
  let steps = 0;
  process.env.STEWARD_PGLITE_MEMORY = "true";
  const { db, client } = await createReplayPGLiteDb();
  setPGLiteOverride(db, async () => client.close());
  if (mutant !== "none") __setAuditHmacFaultForTests(FAULTS[mutant]);
  try {
    for (const [ti, trace] of traces.entries()) {
      const tenant = `audit-rot-${String(ti)}`;
      // Model MAC value -> stored MAC hex (0 is the genesis hash).
      const macHex = new Map<number, string>([[0, ZERO]]);
      // Model MAC value -> the row as first written.
      const written = new Map<number, StoredRow>();
      for (const state of trace.states) {
        noteReplayStep("audit_hmac_rotation", trace, state);
        if (state.vars.event === undefined) continue;
        const where = `${trace.source}:${String(state.index)}`;
        const diverge = (detail: string): never => {
          throw new ReplayDivergence(`[audit_hmac_rotation] divergence ${where}: ${detail}`);
        };
        const e = asRecord(state.vars.event, "event");
        const op = asStr(e.op, "op");
        const ring = asMap(state.vars.ring, "ring");
        const chain = (state.vars.chain as ItfValue[]).map((r) => asRecord(r, "row"));
        configure(ring, keys);
        let outcome = op;
        if (op === "append") {
          const kid = asInt(e.kid, "kid");
          const before = (await readChain(tenant)).at(-1);
          if (kid === 0) await legacyWrite(tenant, asInt(chain.at(-1)?.body, "body"));
          else
            await writeAuditEvent({
              tenantId: tenant,
              actorType: "system",
              action: actionOf(asInt(chain.at(-1)?.body, "body")),
            });
          const row = (await readChain(tenant)).at(-1) ?? diverge("append stored nothing");
          const model = chain.at(-1) ?? diverge("append with no model row");
          if (row.kid !== kidName(kid))
            diverge(`stored kid ${String(row.kid)}, model ${String(kidName(kid))}`);
          if (row.prev !== macHex.get(asInt(model.prev, "prev")))
            diverge("stored prev_hash is not the model predecessor MAC");
          macHex.set(asInt(model.mac, "mac"), row.hmac);
          written.set(asInt(model.mac, "mac"), row);
          const rotated =
            before !== undefined && (before.kid ?? "legacy") !== (row.kid ?? "legacy");
          outcome = kid === 0 ? "append:legacy_row" : rotated ? "append:across_kids" : "append:ok";
        } else if (op === "relabel" || op === "edit" || op === "truncate" || op === "swap") {
          // The attacker rewrites the tenant's rows to the model chain.
          await getDb().execute(sql`DELETE FROM audit_events WHERE tenant_id = ${tenant}`);
          for (const [i, m] of chain.entries()) {
            const src = written.get(asInt(m.mac, "mac")) ?? diverge("tampered row has no source");
            await getDb().execute(sql`INSERT INTO audit_events
              (tenant_id, seq, prev_hash, hmac, hmac_kid, actor_type, action, created_at)
              VALUES (${tenant}, ${i + 1}, ${new Uint8Array(Buffer.from(src.prev, "hex"))},
                ${new Uint8Array(Buffer.from(src.hmac, "hex"))}, ${kidName(asInt(m.kid, "kid"))},
                'system', ${actionOf(asInt(m.body, "body"))}, ${src.createdAt}::timestamptz)`);
          }
        } else if (op === "verify") {
          const res = await verifyChain(tenant);
          const actual = res.valid ? "valid" : "broken";
          if (actual !== asStr(e.result, "result"))
            diverge(`verify ${actual}, model ${asStr(e.result, "result")}`);
          const kids = new Set(chain.map((r) => asInt(r.kid, "kid") || 1));
          const unknown = [...kids].some((k) => asStr(ring.get(k), "ring") === "absent");
          outcome = `verify:${actual}${unknown ? "_unknown_kid" : kids.size > 1 ? "_multi_kid" : ""}`;
        } else if (!["init", "stage", "activate", "retire", "unsafeRetire"].includes(op))
          diverge(`unexpected op ${op}`);
        bump(outcome);
        steps++;
      }
    }
  } finally {
    if (mutant !== "none") __setAuditHmacFaultForTests(null);
    await closeDb();
    for (const [k, v] of saved) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
  return { steps, outcomes };
}

async function verifyChain(tenant: string) {
  const { verifyAuditChain } = (await import("../../../api/src/services/audit")) as {
    verifyAuditChain: (t: string) => Promise<{ valid: boolean }>;
  };
  return verifyAuditChain(tenant);
}
