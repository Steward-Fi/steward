/**
 * `bun run scripts/gate.ts [--target <name|all>] [--no-cache] [--require-clean] [--strict-tools] [--json]`
 *
 * Fail-closed, content-addressed verification gate DAG for the formal
 * invariants harness. Every run writes a JSON receipt to `.runs/gates/`.
 *
 * Guarantees:
 * - The plan's targets are written to the receipt as `expectedTargets`; the gate
 *   passes only if every expected target produced exactly one `pass`/`cached` step.
 *   An empty, missing, duplicate, crashed, or timed-out target is never green.
 * - A step is re-run only when its scoped input digest (file contents + command +
 *   upstream digests) changed. Only `pass` results are ever cached; `fail`,
 *   `infra_fail`, and `skipped_tool_missing` are never cached.
 * - Each step has a hard wall-clock `timeoutMs`; on expiry the process is
 *   killed with SIGKILL and the step is `infra_fail`.
 * - `--strict-tools`: a missing required tool is `infra_fail`, not a skip.
 * - Required-tool resolution happens before the cache lookup, so a cached pass
 *   can never mask a missing tool; under `--strict-tools` that step is
 *   `infra_fail` with exit 127.
 * - An ordinary `fail` stops the plan unless the step sets `continueOnFailure`
 *   (today only `formal-vacuity`). Such a step records its failure, later steps
 *   still run and report real results, and the aggregate verdict stays FAIL.
 *   `infra_fail` (missing tool, timeout, signal) always stops the plan.
 * - `--require-clean`: a dirty worktree fails the gate even if every step passed.
 * - `expectExitCode` lets a step assert a specific non-zero exit (used by
 *   `itf-mutant`, which must observe the replay FAILING under injected mutants).
 */
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { Glob } from "bun";

export type StepStatus = "pass" | "cached" | "fail" | "infra_fail" | "skipped_tool_missing";

export interface GateStepSpec {
  readonly name: string;
  readonly dependsOn: readonly string[];
  readonly inputGlobs: readonly string[];
  readonly command: readonly string[];
  readonly cwd?: string;
  readonly env?: Readonly<Record<string, string>>;
  /** Executable that must exist (resolved via PATH and `toolSearchDirs`). */
  readonly requiredTool?: string;
  readonly toolSearchDirs?: readonly string[];
  /** When false, a missing tool is a skip even under `--strict-tools`. Default true. */
  readonly strictRequired?: boolean;
  /** Hard wall-clock deadline (default 120_000 ms). Exceeded -> SIGKILL -> `infra_fail`. */
  readonly timeoutMs?: number;
  /** Exit code that counts as a pass (default 0). */
  readonly expectExitCode?: number;
  /** Set false for steps whose inputs cannot be digested cheaply (always re-run). */
  readonly cacheable?: boolean;
  /**
   * When true, an ordinary `fail` is recorded but later steps still run (the
   * verdict stays FAIL). Never applies to `infra_fail`. Default false.
   */
  readonly continueOnFailure?: boolean;
}

export interface GateStepReceipt {
  readonly name: string;
  readonly status: StepStatus;
  readonly inputHash: string;
  readonly cached: boolean;
  readonly exitCode: number;
  readonly signalCode: string | null;
  readonly timedOut: boolean;
  readonly durationMs: number;
  readonly stdoutTail: string;
  readonly stderrTail: string;
}

export interface GateReceipt {
  readonly schemaVersion: 1;
  readonly gitSha: string;
  readonly dirty: boolean;
  readonly target: string;
  readonly strictTools: boolean;
  readonly requireClean: boolean;
  readonly expectedTargets: readonly string[];
  readonly missingTargets: readonly string[];
  readonly duplicateTargets: readonly string[];
  readonly status: "pass" | "fail";
  readonly failureReason: string | null;
  readonly inputHash: string;
  readonly startedAt: string;
  readonly durationMs: number;
  readonly exitCode: number;
  readonly steps: readonly GateStepReceipt[];
  readonly receiptPath: string;
}

interface CachedStepEntry {
  readonly schemaVersion: 1;
  readonly name: string;
  readonly inputHash: string;
  readonly status: "pass";
  readonly verifiedAt: string;
}

const TAIL_CHARS = 1200;
const DEFAULT_STEP_TIMEOUT_MS = 120_000;
const EXCLUDED_PREFIXES = [".git/", ".runs/", ".turbo/"];

function normalizePath(p: string): string {
  return p.split(sep).join("/");
}

function tail(text: string): string {
  const t = text.trim();
  return t.length <= TAIL_CHARS ? t : t.slice(t.length - TAIL_CHARS);
}

function expandGlobs(root: string, patterns: readonly string[]): string[] {
  const matched = new Set<string>();
  for (const pattern of patterns) {
    for (const entry of new Glob(pattern).scanSync({ cwd: root, onlyFiles: true, dot: true })) {
      const rel = normalizePath(entry);
      if (EXCLUDED_PREFIXES.some((p) => rel.startsWith(p))) continue;
      if (rel.includes("node_modules/") || rel.includes("/dist/")) continue;
      matched.add(rel);
    }
  }
  return [...matched].sort();
}

/** Deterministic SHA-256 digest of a step's command, env, scoped input files, and upstream digests. */
export function computeStepInputHash(
  root: string,
  spec: GateStepSpec,
  upstreamHashes: Readonly<Record<string, string>>,
): string {
  const hash = createHash("sha256");
  hash.update(`step:${spec.name}\ncmd:${spec.command.join("\0")}\ncwd:${spec.cwd ?? "."}\n`);
  hash.update(`expect:${String(spec.expectExitCode ?? 0)}\n`);
  for (const [k, v] of Object.entries(spec.env ?? {}).sort(([a], [b]) => a.localeCompare(b))) {
    hash.update(`env:${k}=${v}\n`);
  }
  for (const dep of [...spec.dependsOn].sort()) {
    hash.update(`dep:${dep}=${upstreamHashes[dep] ?? "MISSING"}\n`);
  }
  for (const rel of expandGlobs(root, spec.inputGlobs)) {
    const bytes = readFileSync(join(root, rel));
    hash.update(`file:${rel}:${String(bytes.length)}\n`);
    hash.update(bytes);
    hash.update("\n");
  }
  return hash.digest("hex");
}

function resolveTool(tool: string, dirs: readonly string[] = []): string | null {
  for (const dir of dirs) {
    const candidate = join(dir, tool);
    if (existsSync(candidate)) return candidate;
  }
  return Bun.which(tool);
}

function readGitMetadata(root: string): { gitSha: string; dirty: boolean } {
  const sha = Bun.spawnSync(["git", "rev-parse", "HEAD"], {
    cwd: root,
    stdout: "pipe",
    stderr: "pipe",
  });
  if (sha.exitCode !== 0) return { gitSha: "unknown", dirty: true };
  const status = Bun.spawnSync(["git", "status", "--porcelain"], {
    cwd: root,
    stdout: "pipe",
    stderr: "pipe",
  });
  // Fail closed: if status cannot be read, treat the tree as dirty.
  const dirty = status.exitCode !== 0 || new TextDecoder().decode(status.stdout).trim().length > 0;
  return { gitSha: new TextDecoder().decode(sha.stdout).trim(), dirty };
}

const DAFNY_GLOB = "packages/invariants/dafny/*.dfy";
const INVARIANTS_INPUTS = [
  DAFNY_GLOB,
  "packages/invariants/package.json",
  "packages/invariants/quint/*.qnt",
  "packages/invariants/src/**/*.ts",
];
const REPLAYED_SOURCES = [
  "packages/auth/src/**/*.ts",
  "packages/vault/src/protected-signer.ts",
  "packages/vault/src/protected-claim*.ts",
  "packages/vault/src/protected-admission.ts",
  "packages/policy-engine/src/**/*.ts",
  "packages/shared/src/**/*.ts",
  "packages/trade-sessions/src/**/*.ts",
  "packages/api/src/services/delegation-chains.ts",
  "packages/api/src/routes/delegations.ts",
  "packages/api/src/routes/oidc-provider.ts",
  "packages/api/src/routes/safe.ts",
  "packages/api/src/services/recent-mfa.ts",
  "packages/vault/src/safe-orchestrator.ts",
  "packages/db/src/schema.ts",
  "packages/db/drizzle/0128_safe_orchestrator.sql",
  "packages/api/src/routes/auth.ts",
  "packages/db/drizzle/0129_delegation_chains.sql",
  "packages/db/drizzle/0132_delegation_grantor_type.sql",
  "packages/db/drizzle/0133_spend_attempts.sql",
  "packages/db/drizzle/0137_spend_attempt_nonce.sql",
  "packages/db/drizzle/0138_spend_attempt_ack.sql",
  "packages/db/drizzle/0139_spend_attempt_receipt.sql",
  "packages/db/drizzle/0140_spend_attempt_link.sql",
  "packages/db/src/spend-attempt.ts",
  "packages/vault/src/evm-nonce-manager.ts",
  "packages/db/src/audit-hmac-keyring.ts",
  "packages/db/src/audit-chain.ts",
  "packages/api/src/services/audit.ts",
  "packages/db/drizzle/0141_audit_hmac_kid.sql",
  "packages/db/src/rls-readiness.ts",
  "packages/api/src/rls-readiness.ts",
  "bun.lock",
];

/** Default verification DAG. */
export function defaultGateSpecs(root: string): readonly GateStepSpec[] {
  const bins = [
    join(root, "packages/invariants/node_modules/.bin"),
    join(root, "node_modules/.bin"),
  ];
  return [
    {
      name: "hygiene",
      dependsOn: [],
      // Scans every tracked and untracked file; a full-tree digest would cost
      // more than the scan itself, so this step is never cached.
      inputGlobs: ["scripts/check-hygiene.ts"],
      command: ["bun", "scripts/check-hygiene.ts"],
      cacheable: false,
      timeoutMs: 60_000,
    },
    {
      name: "formal-vacuity",
      dependsOn: [],
      // Drift checks depend on git history, so HEAD is an input (see runGate).
      inputGlobs: ["scripts/check-formal-vacuity.ts", ...INVARIANTS_INPUTS],
      command: ["bun", "scripts/check-formal-vacuity.ts"],
      timeoutMs: 30_000,
      // Vacuity supplies diagnostics, not artifacts: both provers include it in
      // the plan and digest but can run on the same sources even if it finds drift.
      continueOnFailure: true,
    },
    {
      name: "dafny-verify",
      dependsOn: ["formal-vacuity"],
      inputGlobs: [
        DAFNY_GLOB,
        "packages/shared/src/delegation.ts",
        "packages/api/src/services/delegation-chains.ts",
        "packages/api/src/routes/delegations.ts",
      ],
      // No shell interpolation. With no proofs, `dafny verify` itself fails.
      command: ["dafny", "verify", ...expandGlobs(root, [DAFNY_GLOB])],
      requiredTool: "dafny",
      timeoutMs: 120_000,
    },
    {
      name: "dafny-audit",
      // After dafny-verify, so this one target runs all three proof layers.
      dependsOn: ["dafny-verify"],
      inputGlobs: [
        DAFNY_GLOB,
        "scripts/check-dafny-soundness.ts",
        "scripts/check-formal-vacuity.ts",
      ],
      // Dafny's own view of the proofs: zero `dafny audit` findings, and a body
      // on every declaration of the resolved program.
      command: ["bun", "scripts/check-dafny-soundness.ts", ...expandGlobs(root, [DAFNY_GLOB])],
      requiredTool: "dafny",
      timeoutMs: 120_000,
    },
    {
      name: "quint-check",
      dependsOn: ["formal-vacuity"],
      inputGlobs: ["packages/invariants/package.json", "packages/invariants/quint/*.qnt"],
      command: ["bun", "run", "--cwd", "packages/invariants", "check:quint"],
      requiredTool: "quint",
      toolSearchDirs: bins,
      // 202s locally with audit_hmac_rotation's nine required runs.
      timeoutMs: 300_000,
    },
    {
      name: "itf-replay",
      dependsOn: ["quint-check"],
      inputGlobs: [...INVARIANTS_INPUTS, ...REPLAYED_SOURCES],
      command: ["bun", "packages/invariants/src/replay/itf-replay.ts"],
      env: { REPLAY_MUTANT: "0" },
      requiredTool: "quint",
      toolSearchDirs: bins,
      // Three local runs: 158-163s before the PGlite template, 157-160s after.
      timeoutMs: 300_000,
    },
    {
      name: "itf-mutant",
      dependsOn: ["itf-replay"],
      inputGlobs: [...INVARIANTS_INPUTS, ...REPLAYED_SOURCES],
      command: ["bun", "packages/invariants/src/replay/itf-replay.ts"],
      env: { REPLAY_MUTANT: "1" },
      // Exit 1 = every mutant was detected. 0 (mutants survived silently),
      // 2 (infra error) and 3 (some survived) all fail this step.
      expectExitCode: 1,
      requiredTool: "quint",
      toolSearchDirs: bins,
      // Three local runs: 265-269s before the PGlite template, 175-178s after.
      timeoutMs: 300_000,
    },
    {
      name: "trace-checker",
      dependsOn: [],
      inputGlobs: [
        "packages/invariants/src/trace-checker.ts",
        "packages/invariants/src/trace-fixtures.ts",
        "packages/invariants/src/__tests__/*.ts",
      ],
      command: ["bun", "packages/invariants/src/trace-checker.ts", "selftest"],
      timeoutMs: 30_000,
    },
  ];
}

/** Topologically orders the plan for a target; throws on duplicates, cycles, unknown targets. */
export function resolveExecutionOrder(
  specs: readonly GateStepSpec[],
  target: string,
): GateStepSpec[] {
  const byName = new Map<string, GateStepSpec>();
  for (const s of specs) {
    if (byName.has(s.name)) throw new Error(`Duplicate gate step '${s.name}'`);
    byName.set(s.name, s);
  }
  const ordered: GateStepSpec[] = [];
  const done = new Set<string>();
  const visiting = new Set<string>();
  const visit = (name: string) => {
    if (done.has(name)) return;
    if (visiting.has(name)) throw new Error(`Cycle in gate DAG at '${name}'`);
    const spec = byName.get(name);
    if (!spec) throw new Error(`Unknown gate target '${name}'`);
    visiting.add(name);
    for (const dep of spec.dependsOn) visit(dep);
    visiting.delete(name);
    done.add(name);
    ordered.push(spec);
  };
  if (target === "all") for (const s of specs) visit(s.name);
  else visit(target);
  return ordered;
}

/** Fail-closed verdict over the explicit expected-target manifest. */
export function evaluateVerdictsFailClosed(
  expectedTargets: readonly string[],
  steps: readonly GateStepReceipt[],
  strictRequiredByName: ReadonlyMap<string, boolean>,
  strictTools: boolean,
): {
  passed: boolean;
  missingTargets: string[];
  duplicateTargets: string[];
  reason: string | null;
} {
  if (expectedTargets.length === 0) {
    return {
      passed: false,
      missingTargets: [],
      duplicateTargets: [],
      reason: "no expected targets",
    };
  }
  const counts = new Map<string, number>();
  const byName = new Map<string, GateStepReceipt>();
  for (const s of steps) {
    counts.set(s.name, (counts.get(s.name) ?? 0) + 1);
    byName.set(s.name, s);
  }
  const duplicateTargets = [...counts]
    .filter(([, n]) => n > 1)
    .map(([k]) => k)
    .sort();
  const missingTargets = expectedTargets.filter((t) => !byName.has(t));
  if (duplicateTargets.length > 0) {
    return {
      passed: false,
      missingTargets,
      duplicateTargets,
      reason: `duplicate steps: ${duplicateTargets.join(",")}`,
    };
  }
  const problems: string[] = [];
  if (missingTargets.length > 0) problems.push(`missing targets: ${missingTargets.join(",")}`);
  for (const name of expectedTargets) {
    const step = byName.get(name);
    if (!step) continue; // already counted in missingTargets
    if (step.status === "pass" || step.status === "cached") continue;
    if (
      step.status === "skipped_tool_missing" &&
      !(strictTools && (strictRequiredByName.get(name) ?? true))
    ) {
      continue;
    }
    problems.push(`${name}: ${step.status}`);
  }
  return {
    passed: problems.length === 0,
    missingTargets,
    duplicateTargets,
    reason: problems.join("; ") || null,
  };
}

export interface RunGateOptions {
  readonly root: string;
  readonly target?: string;
  readonly noCache?: boolean;
  readonly requireClean?: boolean;
  readonly strictTools?: boolean;
  readonly specs?: readonly GateStepSpec[];
  /** Directory for receipts and cache (default `<root>/.runs/gates`). */
  readonly runsDir?: string;
}

function receiptFor(
  spec: GateStepSpec,
  inputHash: string,
  partial: Partial<GateStepReceipt> & Pick<GateStepReceipt, "status">,
): GateStepReceipt {
  return {
    name: spec.name,
    inputHash,
    cached: false,
    exitCode: 0,
    signalCode: null,
    timedOut: false,
    durationMs: 0,
    stdoutTail: "",
    stderrTail: "",
    ...partial,
  };
}

/** Executes the plan, writes a receipt, and caches only passing steps. */
export function runGate(options: RunGateOptions): GateReceipt {
  const root = options.root;
  const target = options.target ?? "all";
  const strictTools = options.strictTools ?? false;
  const requireClean = options.requireClean ?? false;
  const specs = options.specs ?? defaultGateSpecs(root);
  const plan = resolveExecutionOrder(specs, target);
  const expectedTargets = plan.map((s) => s.name);
  const strictRequiredByName = new Map(plan.map((s) => [s.name, s.strictRequired ?? true]));

  const receiptsDir = options.runsDir ?? join(root, ".runs", "gates");
  const cacheDir = join(receiptsDir, "cache");
  mkdirSync(cacheDir, { recursive: true });

  const { gitSha, dirty } = readGitMetadata(root);
  const startedMs = Date.now();
  const startedAt = new Date(startedMs).toISOString();
  const stepHashes: Record<string, string> = { HEAD: gitSha };
  const steps: GateStepReceipt[] = [];

  for (const spec of plan) {
    // HEAD participates in every digest: drift and hygiene results depend on git state.
    const inputHash = computeStepInputHash(
      root,
      { ...spec, dependsOn: [...spec.dependsOn, "HEAD"] },
      stepHashes,
    );
    stepHashes[spec.name] = inputHash;
    const toolDirs = spec.toolSearchDirs ?? [];
    if (spec.requiredTool && !resolveTool(spec.requiredTool, toolDirs)) {
      const required = spec.strictRequired ?? true;
      const msg = `required tool '${spec.requiredTool}' not found`;
      if (strictTools && required) {
        steps.push(
          receiptFor(spec, inputHash, {
            status: "infra_fail",
            exitCode: 127,
            stderrTail: `${msg} (--strict-tools)`,
          }),
        );
        break;
      }
      steps.push(receiptFor(spec, inputHash, { status: "skipped_tool_missing", stderrTail: msg }));
      continue;
    }

    const cacheFile = join(cacheDir, `${spec.name}-${inputHash}.json`);
    const cacheable = spec.cacheable ?? true;
    if (cacheable && !options.noCache && existsSync(cacheFile)) {
      try {
        const c = JSON.parse(readFileSync(cacheFile, "utf8")) as Partial<CachedStepEntry>;
        if (
          c.schemaVersion === 1 &&
          c.name === spec.name &&
          c.inputHash === inputHash &&
          c.status === "pass"
        ) {
          steps.push(receiptFor(spec, inputHash, { status: "cached", cached: true }));
          continue;
        }
      } catch {
        // Corrupt cache entry: ignore and re-run.
      }
    }

    const stepStart = Date.now();
    const cmd = [...spec.command];
    const timeoutMs = spec.timeoutMs ?? DEFAULT_STEP_TIMEOUT_MS;
    const res = Bun.spawnSync(cmd, {
      cwd: spec.cwd ? join(root, spec.cwd) : root,
      stdout: "pipe",
      stderr: "pipe",
      env: {
        ...process.env,
        ...spec.env,
        PATH: [...toolDirs, process.env.PATH ?? ""].join(":"),
      },
      timeout: timeoutMs,
      killSignal: "SIGKILL",
    });
    const durationMs = Date.now() - stepStart;
    const stdoutTail = tail(new TextDecoder().decode(res.stdout));
    const stderrText = new TextDecoder().decode(res.stderr);
    const signalCode = res.signalCode ?? null;
    const timedOut =
      res.exitedDueToTimeout === true || (signalCode === "SIGKILL" && durationMs >= timeoutMs - 50);
    const expected = spec.expectExitCode ?? 0;

    if (signalCode !== null || res.exitCode === null || timedOut) {
      steps.push(
        receiptFor(spec, inputHash, {
          status: "infra_fail",
          exitCode: res.exitCode ?? 137,
          signalCode,
          timedOut,
          durationMs,
          stdoutTail,
          stderrTail: tail(
            stderrText ||
              (timedOut
                ? `step '${spec.name}' exceeded ${String(timeoutMs)}ms and was killed with SIGKILL`
                : `step '${spec.name}' terminated by signal ${String(signalCode)}`),
          ),
        }),
      );
      break;
    }
    if (res.exitCode === expected) {
      const entry: CachedStepEntry = {
        schemaVersion: 1,
        name: spec.name,
        inputHash,
        status: "pass",
        verifiedAt: new Date().toISOString(),
      };
      if (cacheable) writeFileSync(cacheFile, `${JSON.stringify(entry, null, 2)}\n`);
      steps.push(
        receiptFor(spec, inputHash, {
          status: "pass",
          exitCode: res.exitCode,
          durationMs,
          stdoutTail,
          stderrTail: tail(stderrText),
        }),
      );
      continue;
    }
    steps.push(
      receiptFor(spec, inputHash, {
        status: "fail",
        exitCode: res.exitCode,
        durationMs,
        stdoutTail,
        stderrTail: tail(stderrText),
      }),
    );
    // Only steps that opt in via `continueOnFailure` (diagnostic-only steps such
    // as formal-vacuity) let the plan continue past an ordinary failure. All
    // other failures, and every infrastructure failure above, stop the plan.
    if (spec.continueOnFailure !== true) break;
  }

  const verdict = evaluateVerdictsFailClosed(
    expectedTargets,
    steps,
    strictRequiredByName,
    strictTools,
  );
  const cleanFailure = requireClean && dirty;
  const passed = verdict.passed && !cleanFailure;
  const failureReason = !verdict.passed
    ? verdict.reason
    : cleanFailure
      ? "worktree is dirty (--require-clean)"
      : null;
  const aggregateHash = createHash("sha256")
    .update(steps.map((s) => `${s.name}:${s.inputHash}:${s.status}`).join("\n"))
    .digest("hex");
  const ts = startedAt.replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
  const receiptPath = join(receiptsDir, `receipt-${ts}-${target}.json`);
  const receipt: GateReceipt = {
    schemaVersion: 1,
    gitSha,
    dirty,
    target,
    strictTools,
    requireClean,
    expectedTargets,
    missingTargets: verdict.missingTargets,
    duplicateTargets: verdict.duplicateTargets,
    status: passed ? "pass" : "fail",
    failureReason,
    inputHash: aggregateHash,
    startedAt,
    durationMs: Date.now() - startedMs,
    exitCode: passed ? 0 : 1,
    steps,
    receiptPath,
  };
  writeFileSync(receiptPath, `${JSON.stringify(receipt, null, 2)}\n`);
  writeFileSync(join(receiptsDir, "latest.json"), `${JSON.stringify(receipt, null, 2)}\n`);
  return receipt;
}

function parseArgs(argv: readonly string[]) {
  const opts = {
    target: "all",
    noCache: false,
    requireClean: false,
    strictTools: false,
    json: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--target") {
      const v = argv[i + 1];
      if (!v) throw new Error("--target requires a value");
      opts.target = v;
      i += 1;
    } else if (a === "--no-cache") opts.noCache = true;
    else if (a === "--require-clean") opts.requireClean = true;
    else if (a === "--strict-tools") opts.strictTools = true;
    else if (a === "--json") opts.json = true;
    else throw new Error(`Unknown argument '${String(a)}'`);
  }
  return opts;
}

if (import.meta.main) {
  let args: ReturnType<typeof parseArgs>;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(2);
  }
  const root = resolve(import.meta.dir, "..");
  const receipt = runGate({ root, ...args });
  if (args.json) {
    console.log(JSON.stringify(receipt, null, 2));
  } else {
    for (const s of receipt.steps) {
      console.log(`[gate] ${s.name.padEnd(15)} ${s.status.padEnd(20)} ${String(s.durationMs)}ms`);
      if (s.status !== "pass" && s.status !== "cached") {
        if (s.stdoutTail) console.log(s.stdoutTail);
        if (s.stderrTail) console.error(s.stderrTail);
      }
    }
    for (const m of receipt.missingTargets) console.log(`[gate] ${m.padEnd(15)} NOT RUN (missing)`);
    console.log(
      `[gate] ${receipt.status.toUpperCase()} target=${receipt.target} strictTools=${String(receipt.strictTools)}${receipt.failureReason ? ` reason=${receipt.failureReason}` : ""}`,
    );
    console.log(`[gate] receipt: ${receipt.receiptPath}`);
  }
  process.exit(receipt.exitCode);
}
