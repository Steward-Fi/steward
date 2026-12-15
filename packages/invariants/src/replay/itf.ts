/**
 * Informal Trace Format (ITF) decoding and Quint trace generation helpers.
 *
 * ITF encodes Quint values with tagged JSON objects (`#bigint`, `#map`, `#set`,
 * `#tup`). `decodeItfValue` turns them into plain JS values so replay adapters
 * can compare model state against the real Steward implementation.
 */
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export type ItfValue =
  | number
  | string
  | boolean
  | null
  | ItfValue[]
  | Map<ItfValue, ItfValue>
  | Set<ItfValue>
  | { [key: string]: ItfValue };

export interface ItfState {
  readonly index: number;
  readonly vars: Readonly<Record<string, ItfValue>>;
}

export interface ItfTrace {
  readonly source: string;
  readonly states: readonly ItfState[];
}

/** Decodes one tagged ITF JSON value into a plain JS value (Map/Set for collections). */
export function decodeItfValue(raw: unknown): ItfValue {
  if (raw === null || typeof raw === "string" || typeof raw === "boolean") return raw;
  if (typeof raw === "number") return raw;
  if (Array.isArray(raw)) return raw.map(decodeItfValue);
  if (typeof raw === "object") {
    const obj = raw as Record<string, unknown>;
    if ("#bigint" in obj) {
      const n = Number(obj["#bigint"]);
      if (!Number.isSafeInteger(n))
        throw new Error(`ITF bigint out of safe range: ${obj["#bigint"]}`);
      return n;
    }
    if ("#map" in obj) {
      const entries = obj["#map"] as unknown[][];
      return new Map(entries.map(([k, v]) => [decodeItfValue(k), decodeItfValue(v)]));
    }
    if ("#set" in obj) return new Set((obj["#set"] as unknown[]).map(decodeItfValue));
    if ("#tup" in obj) return (obj["#tup"] as unknown[]).map(decodeItfValue);
    const out: Record<string, ItfValue> = {};
    for (const [k, v] of Object.entries(obj)) out[k] = decodeItfValue(v);
    return out;
  }
  throw new Error(`Unsupported ITF value: ${String(raw)}`);
}

/** Parses an ITF JSON document. Fails closed on an empty or malformed trace. */
export function parseItfTrace(json: string, source: string): ItfTrace {
  const doc = JSON.parse(json) as { states?: unknown };
  if (!Array.isArray(doc.states) || doc.states.length === 0) {
    throw new Error(`ITF trace ${source} has no states`);
  }
  const states = doc.states.map((s, i) => {
    const { "#meta": _meta, ...rest } = s as Record<string, unknown>;
    const vars: Record<string, ItfValue> = {};
    for (const [k, v] of Object.entries(rest)) vars[k] = decodeItfValue(v);
    return { index: i, vars };
  });
  return { source, states };
}

/** A genuine model-vs-implementation mismatch (the only error that counts as a mutant kill). */
export class ReplayDivergence extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ReplayDivergence";
  }
}

// ─── Typed accessors (throw on shape drift instead of coercing) ──────────────

export function asInt(v: ItfValue | undefined, what: string): number {
  if (typeof v !== "number") throw new Error(`Expected int for ${what}, got ${String(v)}`);
  return v;
}

export function asStr(v: ItfValue | undefined, what: string): string {
  if (typeof v !== "string") throw new Error(`Expected string for ${what}, got ${String(v)}`);
  return v;
}

export function asBool(v: ItfValue | undefined, what: string): boolean {
  if (typeof v !== "boolean") throw new Error(`Expected bool for ${what}, got ${String(v)}`);
  return v;
}

export function asMap(v: ItfValue | undefined, what: string): Map<ItfValue, ItfValue> {
  if (!(v instanceof Map)) throw new Error(`Expected map for ${what}`);
  return v;
}

export function asSet(v: ItfValue | undefined, what: string): Set<ItfValue> {
  if (!(v instanceof Set)) throw new Error(`Expected set for ${what}`);
  return v;
}

export function asRecord(v: ItfValue | undefined, what: string): Record<string, ItfValue> {
  if (
    v === null ||
    typeof v !== "object" ||
    Array.isArray(v) ||
    v instanceof Map ||
    v instanceof Set
  ) {
    throw new Error(`Expected record for ${what}`);
  }
  return v as Record<string, ItfValue>;
}

/** Reads `mbt::nondetPicks[name]` as `Some(value)`; returns undefined for `None`. */
export function nondetPick(state: ItfState, name: string): ItfValue | undefined {
  const picks = state.vars["mbt::nondetPicks"];
  if (picks === undefined) return undefined;
  const opt = asRecord(asRecord(picks, "nondetPicks")[name], `pick ${name}`);
  return opt.tag === "Some" ? opt.value : undefined;
}

// ─── Quint invocation ────────────────────────────────────────────────────────

export const INVARIANTS_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
export const REPO_ROOT = resolve(INVARIANTS_ROOT, "..", "..");

/** Resolves the pinned Quint CLI from the workspace, falling back to PATH. */
export function resolveQuint(): string {
  for (const candidate of [
    join(INVARIANTS_ROOT, "node_modules", ".bin", "quint"),
    join(REPO_ROOT, "node_modules", ".bin", "quint"),
  ]) {
    if (existsSync(candidate)) return candidate;
  }
  const onPath = Bun.which("quint");
  if (!onPath) throw new Error("quint CLI not found (run bun install)");
  return onPath;
}

function runQuint(args: readonly string[]): void {
  const res = Bun.spawnSync([resolveQuint(), ...args], {
    cwd: INVARIANTS_ROOT,
    stdout: "pipe",
    stderr: "pipe",
  });
  if (res.exitCode !== 0) {
    const out = new TextDecoder().decode(res.stdout) + new TextDecoder().decode(res.stderr);
    throw new Error(`quint ${args.join(" ")} failed (exit ${String(res.exitCode)}):\n${out}`);
  }
}

function readTraces(dir: string): ItfTrace[] {
  const files = readdirSync(dir)
    .filter((f) => f.endsWith(".itf.json"))
    .sort();
  return files.map((f) => parseItfTrace(readFileSync(join(dir, f), "utf8"), f));
}

export interface GenerateOptions {
  readonly spec: string;
  readonly seed: string;
  readonly traces: number;
  readonly maxSteps: number;
  /** Step action to simulate (default `step`). */
  readonly step?: string;
  /** Invariant checked during simulation (default `inv`). */
  readonly invariant?: string;
}

/**
 * Generates live model-based-testing traces via
 * `quint run --mbt --out-itf=...` (random simulation, invariant checked).
 */
export function generateMbtTraces(opts: GenerateOptions): ItfTrace[] {
  const dir = mkdtempSync(join(tmpdir(), "stwd-itf-"));
  try {
    runQuint([
      "run",
      "--mbt",
      `--out-itf=${join(dir, "trace_{seq}.itf.json")}`,
      `--n-traces=${String(opts.traces)}`,
      `--max-samples=${String(opts.traces)}`,
      `--max-steps=${String(opts.maxSteps)}`,
      `--seed=${opts.seed}`,
      `--step=${opts.step ?? "step"}`,
      `--invariant=${opts.invariant ?? "inv"}`,
      join("quint", opts.spec),
    ]);
    const traces = readTraces(dir);
    if (traces.length === 0) throw new Error(`quint produced no traces for ${opts.spec}`);
    return traces;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Emits one ITF trace per named `run ...Test` witness (reachability + adversarial). */
export function generateTestWitnessTraces(spec: string): ItfTrace[] {
  const dir = mkdtempSync(join(tmpdir(), "stwd-itf-test-"));
  try {
    runQuint([
      "test",
      "--match=Test",
      `--out-itf=${join(dir, "{test}_{seq}.itf.json")}`,
      join("quint", spec),
    ]);
    const traces = readTraces(dir);
    if (traces.length === 0) throw new Error(`quint test produced no witness traces for ${spec}`);
    return traces;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
