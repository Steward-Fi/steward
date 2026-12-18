/**
 * Offline safety-invariant checker for Steward evidence traces.
 *
 * Two trace kinds are supported, both as JSONL (one JSON object per line):
 *
 * 1. Audit-log exports (`audit_events` rows). Checked invariants:
 *    - AUDIT_SEQ_MONOTONIC: per tenant, `seq` starts at 1 (or at the first exported
 *      row when `allowPrefixFloor` is set) and increases by exactly 1.
 *    - AUDIT_PREV_HASH_LINK: `prev_hash` of row n equals `hmac` of row n-1
 *      (32 zero bytes for seq 1).
 *    - AUDIT_HMAC: when an HMAC key is supplied, `hmac` recomputes from
 *      `prev_hash || canonical_json(row)` exactly as `@stwd/db` writes it.
 *    - AUDIT_TIME_MONOTONIC: `created_at` never goes backwards within a tenant.
 *    - EXEC_REQUIRES_AUTHORIZATION: an execution event for a resource must be
 *      preceded by an ALLOW policy verdict or an explicit approval for that resource.
 *    - EXEC_AFTER_DENY: no execution after a terminal denial of the same resource.
 *    - EXEC_SINGLE_USE: a resource is executed at most once.
 *
 * 2. Gate receipts (`.runs/gates/receipt-*.json`, one receipt per line or a
 *    single JSON document). Checked invariants (fail-closed verdicts):
 *    - GATE_PASS_REQUIRES_ALL_TARGETS: a `pass` receipt has a non-empty
 *      `expectedTargets`, no missing or duplicate targets, and every expected
 *      step is `pass` or `cached`.
 *    - GATE_EXIT_CODE: `exitCode` is 0 iff `status` is `pass`.
 *    - GATE_NO_CACHED_FAILURE: a `cached` step never carries a non-zero exit code.
 *    - GATE_TIMEOUT_IS_INFRA: a timed-out step is always `infra_fail`.
 *
 * Usage:
 *   bun packages/invariants/src/trace-checker.ts <audit|gate> <file.jsonl>
 *     (set `STEWARD_AUDIT_HMAC_KEY` and/or the `STEWARD_AUDIT_HMAC_KEYS` keyring to
 *      also verify the HMAC chain; each row is checked under its own kid)
 *   bun packages/invariants/src/trace-checker.ts selftest [receipt.json ...]
 *     (valid fixtures must pass, every adversarial fixture must be rejected with
 *      its named rule, and any given gate receipts must satisfy the gate invariants)
 */
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import {
  AuditHmacConfigError,
  type AuditHmacEnv,
  canonicalAuditRowJson,
  LEGACY_AUDIT_HMAC_KID,
  parseAuditHmacKeyring,
} from "@stwd/db/audit-hmac-keyring";

export interface TraceViolation {
  readonly line: number;
  readonly rule: string;
  readonly detail: string;
}

export interface AuditRow {
  readonly tenant_id: string;
  readonly seq: number;
  readonly prev_hash: string;
  readonly hmac: string;
  /** Keyring kid bound into the MAC. Absent or null: legacy row, legacy key. */
  readonly hmac_kid?: string | null;
  readonly actor_type: string;
  readonly actor_id?: string | null;
  readonly action: string;
  readonly resource_type?: string | null;
  readonly resource_id?: string | null;
  readonly metadata?: Record<string, unknown> | null;
  readonly ip_address?: string | null;
  readonly user_agent?: string | null;
  readonly request_id?: string | null;
  readonly created_at: string;
}

export interface AuditCheckOptions {
  /** Raw legacy-kid HMAC key bytes. When no key is given the HMAC check is skipped. */
  readonly hmacKey?: Uint8Array;
  /** Keyring by kid; takes precedence over `hmacKey`. A row with an absent kid fails. */
  readonly hmacKeys?: ReadonlyMap<string, Uint8Array>;
  /** Accept an export whose first row per tenant is not seq 1 (archived prefix). */
  readonly allowPrefixFloor?: boolean;
  readonly executionActions?: ReadonlySet<string>;
  readonly approvalActions?: ReadonlySet<string>;
  readonly denialActions?: ReadonlySet<string>;
}

/** Actions that move value or sign on behalf of a principal. */
export const DEFAULT_EXECUTION_ACTIONS: ReadonlySet<string> = new Set([
  "vault.sign",
  "tx.signed",
  "transaction.broadcasted",
  "vault.execution_authorization.consumed",
  "wallet.action.signed",
]);

/** Explicit human or policy authorizations. `policy.evaluated` counts only with verdict ALLOW. */
export const DEFAULT_APPROVAL_ACTIONS: ReadonlySet<string> = new Set([
  "tx.approved",
  "approval.approve",
  "vault.execution_authorization.minted",
]);

/** Terminal denials. `policy.evaluated` with verdict NACK is also terminal. */
export const DEFAULT_DENIAL_ACTIONS: ReadonlySet<string> = new Set([
  "tx.denied",
  "approval.deny",
  "policy.violation",
  "vault.execution_authorization.rejected",
  "vault.approve.rejected_by_current_policy",
]);

const ZERO_HASH_HEX = "00".repeat(32);

function normalizeHex(value: string): string {
  const v = value.startsWith("\\x")
    ? value.slice(2)
    : value.startsWith("0x")
      ? value.slice(2)
      : value;
  return v.toLowerCase();
}

/** Canonical HMAC preimage body, byte-identical to the `@stwd/db` audit-chain writer. */
export function canonicalAuditJson(row: AuditRow): string {
  const kid = row.hmac_kid ?? null;
  return canonicalAuditRowJson(
    {
      ...(kid === null ? {} : { hmac_kid: kid }),
      tenant_id: row.tenant_id,
      seq: row.seq,
      actor_type: row.actor_type,
      actor_id: row.actor_id ?? null,
      action: row.action,
      resource_type: row.resource_type ?? null,
      resource_id: row.resource_id ?? null,
      metadata: row.metadata ?? {},
      ip_address: row.ip_address ?? null,
      user_agent: row.user_agent ?? null,
      request_id: row.request_id ?? null,
      created_at: new Date(row.created_at).toISOString(),
    },
    kid,
  );
}

/** Computes the chain HMAC for a row given its predecessor hash. */
export function computeAuditHmac(key: Uint8Array, prevHashHex: string, row: AuditRow): string {
  const h = createHmac("sha256", key);
  h.update(Buffer.from(normalizeHex(prevHashHex), "hex"));
  h.update(canonicalAuditJson(row));
  return h.digest("hex");
}

/** Parses JSONL, failing closed on malformed lines (reported as violations). */
export function parseJsonl(text: string): {
  rows: { line: number; value: unknown }[];
  violations: TraceViolation[];
} {
  const rows: { line: number; value: unknown }[] = [];
  const violations: TraceViolation[] = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    const trimmed = raw.trim();
    if (trimmed.length === 0) return;
    try {
      rows.push({ line: i + 1, value: JSON.parse(trimmed) });
    } catch {
      violations.push({ line: i + 1, rule: "TRACE_MALFORMED", detail: "line is not valid JSON" });
    }
  });
  return { rows, violations };
}

function isAuditRow(v: unknown): v is AuditRow {
  if (!v || typeof v !== "object") return false;
  const r = v as Record<string, unknown>;
  return (
    typeof r.tenant_id === "string" &&
    typeof r.seq === "number" &&
    Number.isSafeInteger(r.seq) &&
    typeof r.prev_hash === "string" &&
    typeof r.hmac === "string" &&
    (r.hmac_kid === undefined || r.hmac_kid === null || typeof r.hmac_kid === "string") &&
    typeof r.actor_type === "string" &&
    typeof r.action === "string" &&
    typeof r.created_at === "string" &&
    Number.isFinite(Date.parse(r.created_at))
  );
}

function policyVerdict(row: AuditRow): string | undefined {
  const v = row.metadata?.verdict;
  return typeof v === "string" ? v : undefined;
}

/** Checks an audit-log trace. An empty trace is a violation (nothing proven). */
export function checkAuditTrace(text: string, options: AuditCheckOptions = {}): TraceViolation[] {
  const exec = options.executionActions ?? DEFAULT_EXECUTION_ACTIONS;
  const approve = options.approvalActions ?? DEFAULT_APPROVAL_ACTIONS;
  const deny = options.denialActions ?? DEFAULT_DENIAL_ACTIONS;
  const { rows, violations } = parseJsonl(text);
  if (rows.length === 0 && violations.length === 0) {
    return [{ line: 0, rule: "TRACE_EMPTY", detail: "audit trace has no rows" }];
  }

  const heads = new Map<string, { seq: number; hmac: string; createdAt: number }>();
  // Authorization state keyed by tenant + resource.
  const authorized = new Set<string>();
  const denied = new Set<string>();
  const executed = new Set<string>();

  for (const { line, value } of rows) {
    if (!isAuditRow(value)) {
      violations.push({
        line,
        rule: "TRACE_MALFORMED",
        detail: "row is missing required audit fields",
      });
      continue;
    }
    const row = value;
    const head = heads.get(row.tenant_id);
    const createdAt = Date.parse(row.created_at);
    const prev = normalizeHex(row.prev_hash);
    const hmac = normalizeHex(row.hmac);

    if (head === undefined) {
      if (row.seq !== 1 && !options.allowPrefixFloor) {
        violations.push({
          line,
          rule: "AUDIT_SEQ_MONOTONIC",
          detail: `tenant ${row.tenant_id} chain starts at seq ${String(row.seq)}, expected 1`,
        });
      }
      if (row.seq === 1 && prev !== ZERO_HASH_HEX) {
        violations.push({
          line,
          rule: "AUDIT_PREV_HASH_LINK",
          detail: "seq 1 must link to the zero hash",
        });
      }
    } else {
      if (row.seq !== head.seq + 1) {
        violations.push({
          line,
          rule: "AUDIT_SEQ_MONOTONIC",
          detail: `tenant ${row.tenant_id} seq ${String(row.seq)} follows ${String(head.seq)}`,
        });
      }
      if (prev !== head.hmac) {
        violations.push({
          line,
          rule: "AUDIT_PREV_HASH_LINK",
          detail: `prev_hash does not match hmac of seq ${String(head.seq)}`,
        });
      }
      if (createdAt < head.createdAt) {
        violations.push({
          line,
          rule: "AUDIT_TIME_MONOTONIC",
          detail: "created_at went backwards",
        });
      }
    }

    const keys =
      options.hmacKeys ??
      (options.hmacKey ? new Map([[LEGACY_AUDIT_HMAC_KID, options.hmacKey]]) : undefined);
    if (keys) {
      const key = keys.get(row.hmac_kid ?? LEGACY_AUDIT_HMAC_KID);
      if (!key) {
        violations.push({
          line,
          rule: "AUDIT_HMAC_UNKNOWN_KID",
          detail: `seq ${String(row.seq)} names a kid that is not configured`,
        });
      } else if (computeAuditHmac(key, prev, row) !== hmac) {
        violations.push({
          line,
          rule: "AUDIT_HMAC",
          detail: `hmac mismatch at seq ${String(row.seq)}`,
        });
      }
    }
    heads.set(row.tenant_id, { seq: row.seq, hmac, createdAt });

    if (!row.resource_id) {
      if (exec.has(row.action)) {
        violations.push({
          line,
          rule: "EXEC_REQUIRES_AUTHORIZATION",
          detail: `execution '${row.action}' has no resource_id to bind an authorization to`,
        });
      }
      continue;
    }
    const key = `${row.tenant_id}\u0000${row.resource_id}`;
    if (row.action === "policy.evaluated") {
      const verdict = policyVerdict(row);
      if (verdict === "ALLOW") authorized.add(key);
      else if (verdict === "NACK") {
        denied.add(key);
        authorized.delete(key);
      }
    } else if (approve.has(row.action)) {
      if (!denied.has(key)) authorized.add(key);
    } else if (deny.has(row.action)) {
      denied.add(key);
      authorized.delete(key);
    } else if (exec.has(row.action)) {
      if (executed.has(key)) {
        violations.push({
          line,
          rule: "EXEC_SINGLE_USE",
          detail: `resource ${row.resource_id} executed more than once`,
        });
      }
      if (denied.has(key)) {
        violations.push({
          line,
          rule: "EXEC_AFTER_DENY",
          detail: `resource ${row.resource_id} executed after a terminal denial`,
        });
      } else if (!authorized.has(key)) {
        violations.push({
          line,
          rule: "EXEC_REQUIRES_AUTHORIZATION",
          detail: `resource ${row.resource_id} executed without a prior ALLOW verdict or approval`,
        });
      }
      executed.add(key);
    }
  }
  return violations;
}

const GATE_OK = new Set(["pass", "cached"]);

/** Checks gate receipts. An empty trace is a violation. */
export function checkGateReceipts(text: string): TraceViolation[] {
  const trimmed = text.trim();
  // Accept a single pretty-printed receipt as well as JSONL.
  let parsed: { rows: { line: number; value: unknown }[]; violations: TraceViolation[] };
  if (trimmed.startsWith("{") && trimmed.includes("\n")) {
    try {
      parsed = { rows: [{ line: 1, value: JSON.parse(trimmed) }], violations: [] };
    } catch {
      parsed = parseJsonl(text);
    }
  } else {
    parsed = parseJsonl(text);
  }
  const { rows, violations } = parsed;
  if (rows.length === 0 && violations.length === 0) {
    return [{ line: 0, rule: "TRACE_EMPTY", detail: "gate trace has no receipts" }];
  }
  for (const { line, value } of rows) {
    if (!value || typeof value !== "object") {
      violations.push({ line, rule: "TRACE_MALFORMED", detail: "receipt is not an object" });
      continue;
    }
    const r = value as Record<string, unknown>;
    const status = r.status;
    const expected = Array.isArray(r.expectedTargets) ? (r.expectedTargets as unknown[]) : null;
    const steps = Array.isArray(r.steps) ? (r.steps as Record<string, unknown>[]) : null;
    if ((status !== "pass" && status !== "fail") || expected === null || steps === null) {
      violations.push({
        line,
        rule: "TRACE_MALFORMED",
        detail: "receipt missing status/expectedTargets/steps",
      });
      continue;
    }
    if ((r.exitCode === 0) !== (status === "pass")) {
      violations.push({
        line,
        rule: "GATE_EXIT_CODE",
        detail: `status ${status} with exitCode ${String(r.exitCode)}`,
      });
    }
    for (const s of steps) {
      if (s.status === "cached" && s.exitCode !== 0) {
        violations.push({
          line,
          rule: "GATE_NO_CACHED_FAILURE",
          detail: `step ${String(s.name)} cached with non-zero exit`,
        });
      }
      if (s.timedOut === true && s.status !== "infra_fail") {
        violations.push({
          line,
          rule: "GATE_TIMEOUT_IS_INFRA",
          detail: `timed-out step ${String(s.name)} reported ${String(s.status)}`,
        });
      }
    }
    if (status !== "pass") continue;

    const problems: string[] = [];
    if (expected.length === 0) problems.push("expectedTargets is empty");
    const counts = new Map<string, number>();
    for (const s of steps) counts.set(String(s.name), (counts.get(String(s.name)) ?? 0) + 1);
    for (const [name, n] of counts) if (n > 1) problems.push(`duplicate step ${name}`);
    for (const t of expected) {
      const step = steps.find((s) => s.name === t);
      if (!step) problems.push(`missing target ${String(t)}`);
      else if (!GATE_OK.has(String(step.status)))
        problems.push(`target ${String(t)} is ${String(step.status)}`);
    }
    if (Array.isArray(r.missingTargets) && r.missingTargets.length > 0)
      problems.push("missingTargets non-empty");
    if (Array.isArray(r.duplicateTargets) && r.duplicateTargets.length > 0)
      problems.push("duplicateTargets non-empty");
    for (const p of problems) {
      violations.push({ line, rule: "GATE_PASS_REQUIRES_ALL_TARGETS", detail: p });
    }
  }
  return violations;
}

/**
 * Keys for offline HMAC verification. Structural-only (unauthenticated) mode
 * applies only when all three audit HMAC variables are unset; any of them set,
 * including set-but-empty, runs the shared keyring validation and throws on a
 * config error instead of silently skipping the HMAC check.
 */
export function auditHmacKeysForTrace(
  env: AuditHmacEnv,
): { mode: "authenticated"; keys: ReadonlyMap<string, Uint8Array> } | { mode: "unauthenticated" } {
  if (
    env.STEWARD_AUDIT_HMAC_KEY === undefined &&
    env.STEWARD_AUDIT_HMAC_KEYS === undefined &&
    env.STEWARD_AUDIT_HMAC_ACTIVE_KID === undefined
  ) {
    return { mode: "unauthenticated" };
  }
  // Offline verification never accepts the dev fallback key.
  return {
    mode: "authenticated",
    keys: parseAuditHmacKeyring({ ...env, STEWARD_ALLOW_DEV_SECRETS: undefined }).keys,
  };
}

/** Runs fixtures through the checker. Returns human-readable failures (empty = OK). */
export async function selfTest(receiptFiles: readonly string[] = []): Promise<string[]> {
  const fx = await import("./trace-fixtures");
  const failures: string[] = [];
  const valid = fx.toJsonl(fx.chainRows(fx.validAuditDrafts()));
  const vv = checkAuditTrace(valid, { hmacKey: fx.FIXTURE_HMAC_KEY });
  if (vv.length > 0) failures.push(`valid audit trace rejected: ${JSON.stringify(vv)}`);
  for (const c of fx.adversarialAuditCases()) {
    const got = checkAuditTrace(c.jsonl, { hmacKey: fx.FIXTURE_HMAC_KEY });
    if (!got.some((v) => v.rule === c.expectedRule)) {
      failures.push(`adversarial audit case '${c.name}' not rejected with ${c.expectedRule}`);
    }
  }
  const gv = checkGateReceipts(fx.toJsonl([fx.validGateReceipt()]));
  if (gv.length > 0) failures.push(`valid gate receipt rejected: ${JSON.stringify(gv)}`);
  for (const c of fx.adversarialGateCases()) {
    if (!checkGateReceipts(c.jsonl).some((v) => v.rule === c.expectedRule)) {
      failures.push(`adversarial gate case '${c.name}' not rejected with ${c.expectedRule}`);
    }
  }
  for (const f of receiptFiles) {
    for (const v of checkGateReceipts(readFileSync(f, "utf8"))) {
      failures.push(`${f}:${String(v.line)} ${v.rule}: ${v.detail}`);
    }
  }
  return failures;
}

if (import.meta.main) {
  const [kind, file, ...rest] = process.argv.slice(2);
  if (kind === "selftest") {
    const failures = await selfTest([file, ...rest].filter((f): f is string => Boolean(f)));
    for (const f of failures) console.error(`[trace-checker] ${f}`);
    console.log(
      `[trace-checker] selftest: ${failures.length === 0 ? "OK" : `${String(failures.length)} failure(s)`}`,
    );
    process.exit(failures.length === 0 ? 0 : 1);
  }
  if ((kind !== "audit" && kind !== "gate") || !file) {
    console.error("usage: trace-checker.ts <audit|gate> <file.jsonl>");
    process.exit(2);
  }
  const text = readFileSync(file, "utf8");
  let hmacKeys: ReadonlyMap<string, Uint8Array> | undefined;
  if (kind === "audit") {
    let resolved: ReturnType<typeof auditHmacKeysForTrace> | null = null;
    try {
      resolved = auditHmacKeysForTrace(process.env);
    } catch (error) {
      if (!(error instanceof AuditHmacConfigError)) throw error;
    }
    if (resolved === null) {
      // Fixed text only; validate the keyring with the API or doctor for the reason.
      console.error(
        "[trace-checker] audit HMAC configuration is invalid; refusing to check (run steward doctor)",
      );
      process.exit(2);
    }
    if (resolved.mode === "unauthenticated") {
      console.log(
        "[trace-checker] UNAUTHENTICATED: no audit HMAC key configured; HMACs are NOT checked " +
          "(structure and linkage only).",
      );
    } else {
      hmacKeys = resolved.keys;
    }
  }
  const violations =
    kind === "audit" ? checkAuditTrace(text, { hmacKeys }) : checkGateReceipts(text);
  for (const v of violations) console.error(`${file}:${String(v.line)} ${v.rule}: ${v.detail}`);
  console.log(
    `[trace-checker] ${kind} ${file}: ${violations.length === 0 ? "OK" : `${String(violations.length)} violation(s)`}`,
  );
  process.exit(violations.length === 0 ? 0 : 1);
}
