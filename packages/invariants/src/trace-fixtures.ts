/**
 * Deterministic audit-chain fixtures (valid + adversarial) for the trace checker.
 * Rows are chained with the same HMAC construction the `@stwd/db` writer uses.
 */
import { type AuditRow, computeAuditHmac } from "./trace-checker";

export const FIXTURE_HMAC_KEY = new TextEncoder().encode("fixture-audit-key-0123456789abcdef0123");

const ZERO = "00".repeat(32);

export type AuditDraft = Omit<
  AuditRow,
  "seq" | "prev_hash" | "hmac" | "created_at" | "tenant_id"
> & {
  readonly tenant_id?: string;
};

/** Builds a correctly chained trace from drafts (seq, prev_hash, hmac, timestamps). */
export function chainRows(drafts: readonly AuditDraft[], key = FIXTURE_HMAC_KEY): AuditRow[] {
  const heads = new Map<string, { seq: number; hmac: string }>();
  const base = Date.parse("2026-01-01T00:00:00.000Z");
  return drafts.map((d, i) => {
    const tenant = d.tenant_id ?? "tenant-a";
    const head = heads.get(tenant);
    const seq = head ? head.seq + 1 : 1;
    const prev = head ? head.hmac : ZERO;
    const row: AuditRow = {
      ...d,
      tenant_id: tenant,
      seq,
      prev_hash: prev,
      hmac: "",
      created_at: new Date(base + i * 1000).toISOString(),
    };
    const hmac = computeAuditHmac(key, prev, row);
    heads.set(tenant, { seq, hmac });
    return { ...row, hmac };
  });
}

export function toJsonl(rows: readonly unknown[]): string {
  return `${rows.map((r) => JSON.stringify(r)).join("\n")}\n`;
}

/** A valid trace: auto-approved execution, manual approval execution, and a denied request. */
export function validAuditDrafts(): AuditDraft[] {
  return [
    {
      actor_type: "agent",
      actor_id: "agent-1",
      action: "policy.evaluated",
      resource_id: "tx-1",
      metadata: { verdict: "ALLOW" },
    },
    { actor_type: "agent", actor_id: "agent-1", action: "vault.sign", resource_id: "tx-1" },
    {
      actor_type: "agent",
      actor_id: "agent-1",
      action: "policy.evaluated",
      resource_id: "tx-2",
      metadata: { verdict: "NEEDS_MANUAL" },
    },
    { actor_type: "user", actor_id: "user-1", action: "tx.approved", resource_id: "tx-2" },
    { actor_type: "agent", actor_id: "agent-1", action: "vault.sign", resource_id: "tx-2" },
    {
      actor_type: "agent",
      actor_id: "agent-1",
      action: "policy.evaluated",
      resource_id: "tx-3",
      metadata: { verdict: "NACK" },
    },
    { tenant_id: "tenant-b", actor_type: "user", actor_id: "user-9", action: "auth.login" },
  ];
}

export interface AdversarialCase {
  readonly name: string;
  readonly expectedRule: string;
  readonly jsonl: string;
}

/** Adversarial traces, each of which must trip exactly the named invariant (at least). */
export function adversarialAuditCases(): AdversarialCase[] {
  const valid = chainRows(validAuditDrafts());
  const cases: AdversarialCase[] = [];

  cases.push({
    name: "execution without any policy verdict",
    expectedRule: "EXEC_REQUIRES_AUTHORIZATION",
    jsonl: toJsonl(chainRows([{ actor_type: "agent", action: "vault.sign", resource_id: "tx-9" }])),
  });
  cases.push({
    name: "execution while only queued for manual approval",
    expectedRule: "EXEC_REQUIRES_AUTHORIZATION",
    jsonl: toJsonl(
      chainRows([
        {
          actor_type: "agent",
          action: "policy.evaluated",
          resource_id: "tx-9",
          metadata: { verdict: "NEEDS_MANUAL" },
        },
        { actor_type: "agent", action: "vault.sign", resource_id: "tx-9" },
      ]),
    ),
  });
  cases.push({
    name: "execution after NACK",
    expectedRule: "EXEC_AFTER_DENY",
    jsonl: toJsonl(
      chainRows([
        {
          actor_type: "agent",
          action: "policy.evaluated",
          resource_id: "tx-9",
          metadata: { verdict: "NACK" },
        },
        { actor_type: "user", action: "tx.approved", resource_id: "tx-9" },
        { actor_type: "agent", action: "vault.sign", resource_id: "tx-9" },
      ]),
    ),
  });
  cases.push({
    name: "double execution",
    expectedRule: "EXEC_SINGLE_USE",
    jsonl: toJsonl(
      chainRows([
        {
          actor_type: "agent",
          action: "policy.evaluated",
          resource_id: "tx-9",
          metadata: { verdict: "ALLOW" },
        },
        { actor_type: "agent", action: "vault.sign", resource_id: "tx-9" },
        { actor_type: "agent", action: "vault.sign", resource_id: "tx-9" },
      ]),
    ),
  });
  cases.push({
    name: "deleted middle row (seq gap)",
    expectedRule: "AUDIT_SEQ_MONOTONIC",
    jsonl: toJsonl(valid.filter((_, i) => i !== 2)),
  });
  cases.push({
    name: "reordered rows",
    expectedRule: "AUDIT_PREV_HASH_LINK",
    jsonl: toJsonl([valid[0], valid[2], valid[1], ...valid.slice(3)]),
  });
  cases.push({
    name: "tampered metadata (verdict rewritten)",
    expectedRule: "AUDIT_HMAC",
    jsonl: toJsonl(valid.map((r, i) => (i === 5 ? { ...r, metadata: { verdict: "ALLOW" } } : r))),
  });
  cases.push({
    name: "malformed line",
    expectedRule: "TRACE_MALFORMED",
    jsonl: `${toJsonl(valid)}{not json\n`,
  });
  cases.push({ name: "empty trace", expectedRule: "TRACE_EMPTY", jsonl: "" });
  return cases;
}

function gateStep(name: string, status: string, extra: Record<string, unknown> = {}) {
  return {
    name,
    status,
    inputHash: "0".repeat(64),
    cached: status === "cached",
    exitCode: 0,
    signalCode: null,
    timedOut: false,
    durationMs: 1,
    stdoutTail: "",
    stderrTail: "",
    ...extra,
  };
}

/** A fail-closed-valid passing gate receipt. */
export function validGateReceipt(): Record<string, unknown> {
  return {
    schemaVersion: 1,
    status: "pass",
    exitCode: 0,
    expectedTargets: ["hygiene", "quint-check"],
    missingTargets: [],
    duplicateTargets: [],
    steps: [gateStep("hygiene", "pass"), gateStep("quint-check", "cached")],
  };
}

/** Adversarial gate receipts that claim success they did not earn. */
export function adversarialGateCases(): AdversarialCase[] {
  const v = validGateReceipt();
  const mk = (name: string, expectedRule: string, r: Record<string, unknown>): AdversarialCase => ({
    name,
    expectedRule,
    jsonl: toJsonl([r]),
  });
  return [
    mk("pass with empty expectedTargets", "GATE_PASS_REQUIRES_ALL_TARGETS", {
      ...v,
      expectedTargets: [],
    }),
    mk("pass with a missing target", "GATE_PASS_REQUIRES_ALL_TARGETS", {
      ...v,
      steps: [gateStep("hygiene", "pass")],
    }),
    mk("pass with a skipped tool", "GATE_PASS_REQUIRES_ALL_TARGETS", {
      ...v,
      steps: [gateStep("hygiene", "pass"), gateStep("quint-check", "skipped_tool_missing")],
    }),
    mk("pass with duplicate step", "GATE_PASS_REQUIRES_ALL_TARGETS", {
      ...v,
      steps: [
        gateStep("hygiene", "pass"),
        gateStep("hygiene", "pass"),
        gateStep("quint-check", "pass"),
      ],
    }),
    mk("fail status with exit 0", "GATE_EXIT_CODE", { ...v, status: "fail" }),
    mk("cached failure", "GATE_NO_CACHED_FAILURE", {
      ...v,
      steps: [gateStep("hygiene", "pass"), gateStep("quint-check", "cached", { exitCode: 1 })],
    }),
    mk("timeout reported as plain fail", "GATE_TIMEOUT_IS_INFRA", {
      ...v,
      status: "fail",
      exitCode: 1,
      steps: [gateStep("hygiene", "fail", { timedOut: true, exitCode: 137 })],
    }),
  ];
}
