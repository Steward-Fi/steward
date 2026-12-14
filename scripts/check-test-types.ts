#!/usr/bin/env bun
/**
 * Test-file type-check ratchet.
 *
 * Most package tsconfigs exclude `src/__tests__` so `tsc` builds stay lean,
 * which means test files are never type-checked. Every package that ships
 * test files carries a `tsconfig.test.json` (extends the package config,
 * includes all of `src`, `noEmit`). This script runs `tsc -p` on each one and
 * compares per-file error counts against `scripts/test-typecheck-baseline.json`.
 *
 * The check fails when:
 * - any (package, file) error count is higher than its baseline entry
 *   (a file missing from the baseline has a budget of 0),
 * - a package with test files under `src` has no `tsconfig.test.json`
 *   (discovery starts from the test files, not from the base tsconfig),
 * - a `tsconfig.test.json` is not the canonical minimal shape, weakens any
 *   checking option relative to the package `tsconfig.json`, or does not
 *   include every discovered test file,
 * - `tsc` exits abnormally (a signal, or a status other than 0/1/2), or exits
 *   non-zero without a parseable diagnostic, or
 * - with `--base <ref>`, the committed baseline raises any file's budget or
 *   adds a new file with a positive budget compared with the baseline at
 *   `<ref>` (allowed only when `<ref>` has no baseline yet), or
 * - with `--base <ref>`, a package's effective `tsconfig.json` checking
 *   options are weaker than the same file at `<ref>`. The whole `extends`
 *   chain (root tsconfig included) is resolved through `git show <ref>:...`,
 *   so weakening the base config in the same change cannot hide an error.
 *   Packages with no `tsconfig.json` at `<ref>` are new and exempt.
 *
 * Test files are `.test`/`.spec` with a `.ts`, `.tsx`, `.mts` or `.cts`
 * extension anywhere under a package's `src`.
 *
 * Counts that go down pass with a reminder to lower the baseline. Run with
 * `--update` to rewrite the baseline from the current results; it refuses to
 * write after any failure so an incomplete run can never become the budget.
 *
 * Diagnostics are parsed from native `tsc --pretty false` output. Backslash
 * separators are normalized, but drive-absolute Windows paths are only
 * resolved correctly when the script itself runs on Windows.
 *
 * Run after `bun run typecheck`: workspace dependencies resolve through built
 * `dist` types exactly as in the package builds.
 */
import { spawn, spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { join, relative, resolve, sep } from "node:path";
import ts from "typescript";

export const BASELINE_PATH = "scripts/test-typecheck-baseline.json";
export const TEST_TSCONFIG = "tsconfig.test.json";
const PACKAGE_ROOTS = ["packages", "packages/examples"] as const;
const TEST_FILE_PATTERN = /\.(test|spec)\.(ts|tsx|mts|cts)$/;

/** package dir (repo-relative, posix) -> file (repo-relative, posix) -> error count */
export type Counts = Record<string, Record<string, number>>;

export interface Baseline {
  description: string;
  packages: Counts;
}

export interface Comparison {
  increases: string[];
  decreases: string[];
}

const toPosix = (p: string) => p.split(sep).join("/");

/** Test files (absolute paths) under `dir`, skipping node_modules and dist. */
export function findTestFiles(dir: string): string[] {
  if (!existsSync(dir)) return [];
  const found: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === "dist") continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) found.push(...findTestFiles(full));
    else if (TEST_FILE_PATTERN.test(entry.name)) found.push(full);
  }
  return found.sort();
}

/**
 * Workspace packages (repo-relative dirs). A package is test-bearing when it
 * has a test file under `src`, independent of whether it has any tsconfig.
 */
export function discoverPackages(root: string): { withConfig: string[]; missingConfig: string[] } {
  const withConfig: string[] = [];
  const missingConfig: string[] = [];
  for (const base of PACKAGE_ROOTS) {
    const abs = join(root, base);
    if (!existsSync(abs)) continue;
    for (const name of readdirSync(abs).sort()) {
      const dir = join(abs, name);
      if (!statSync(dir).isDirectory() || !existsSync(join(dir, "package.json"))) continue;
      const rel = toPosix(relative(root, dir));
      if (existsSync(join(dir, TEST_TSCONFIG))) withConfig.push(rel);
      else if (findTestFiles(join(dir, "src")).length > 0) missingConfig.push(rel);
    }
  }
  return { withConfig, missingConfig };
}

// Only these keys may appear in a tsconfig.test.json. Everything else is
// inherited from the package tsconfig.json so the test check cannot drift.
const ALLOWED_TOP_LEVEL = new Set(["extends", "compilerOptions", "include", "exclude"]);
const ALLOWED_COMPILER_OPTIONS = new Set(["noEmit", "rootDir", "types"]);
const ALLOWED_EXCLUDES = new Set(["dist", "node_modules"]);
// Flags enabled by `strict` unless set explicitly.
const STRICT_FAMILY = [
  "noImplicitAny",
  "noImplicitThis",
  "strictNullChecks",
  "strictFunctionTypes",
  "strictBindCallApply",
  "strictPropertyInitialization",
  "strictBuiltinIteratorReturn",
  "alwaysStrict",
  "useUnknownInCatchVariables",
] as const;
// Opt-in checks: when the base enables one, the test config must too.
const OPT_IN_CHECKS = [
  "strict",
  "noUncheckedIndexedAccess",
  "exactOptionalPropertyTypes",
  "noImplicitReturns",
  "noFallthroughCasesInSwitch",
  "noImplicitOverride",
  "noPropertyAccessFromIndexSignature",
  "noUnusedLocals",
  "noUnusedParameters",
] as const;
// Options that skip checking: the test config may enable one only when the
// base already does.
const LOOSENING = ["skipLibCheck", "skipDefaultLibCheck"] as const;

function parseConfig(
  path: string,
  host: ts.ParseConfigHost = ts.sys,
): {
  options: ts.CompilerOptions;
  fileNames: string[];
  errors: string[];
} {
  const read = ts.readConfigFile(path, (file) => host.readFile(file));
  const format = (d: ts.Diagnostic) => ts.flattenDiagnosticMessageText(d.messageText, "\n");
  if (read.error) return { options: {}, fileNames: [], errors: [format(read.error)] };
  const parsed = ts.parseJsonConfigFileContent(
    read.config,
    host,
    resolve(path, ".."),
    undefined,
    path,
  );
  return {
    options: parsed.options,
    fileNames: parsed.fileNames,
    // TS18003 (no inputs) is reported by the coverage check instead.
    errors: parsed.errors.filter((d) => d.code !== 18003).map(format),
  };
}

const git = (root: string, ...args: string[]) =>
  spawnSync("git", args, { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });

/**
 * A config-parsing host that reads files as they exist at git revision `rev`,
 * so `extends` chains (the package tsconfig, the root tsconfig, ...) resolve
 * through that revision rather than the working tree. Paths outside the
 * repository do not exist at a revision and resolve as missing.
 */
export function gitRevisionHost(root: string, rev: string): ts.ParseConfigHost {
  const repoPath = (file: string) => {
    const rel = toPosix(relative(root, resolve(file)));
    return rel.startsWith("../") || rel === ".." ? undefined : rel;
  };
  const cache = new Map<string, string | undefined>();
  const readFile = (file: string) => {
    const rel = repoPath(file);
    if (rel === undefined) return undefined;
    if (!cache.has(rel)) {
      const shown = git(root, "show", `${rev}:${rel}`);
      cache.set(rel, shown.status === 0 ? shown.stdout : undefined);
    }
    return cache.get(rel);
  };
  return {
    useCaseSensitiveFileNames: true,
    readDirectory: () => [],
    fileExists: (file) => readFile(file) !== undefined,
    readFile,
  };
}

const flag = (options: ts.CompilerOptions, name: string) => options[name] === true;
const strictFlag = (options: ts.CompilerOptions, name: string) =>
  typeof options[name] === "boolean" ? options[name] === true : options.strict === true;

/**
 * Checking options that `next` relaxes relative to `prev`: strict-family
 * flags (explicit or implied by `strict`), opt-in checks, `noCheck`, and the
 * lib-check skips.
 */
export function weakenedOptions(prev: ts.CompilerOptions, next: ts.CompilerOptions): string[] {
  const weaker: string[] = [];
  for (const name of STRICT_FAMILY) {
    if (strictFlag(prev, name) && !strictFlag(next, name)) weaker.push(name);
  }
  for (const name of OPT_IN_CHECKS) {
    if (flag(prev, name) && !flag(next, name)) weaker.push(name);
  }
  for (const name of LOOSENING) {
    if (flag(next, name) && !flag(prev, name)) weaker.push(name);
  }
  if (flag(next, "noCheck") && !flag(prev, "noCheck")) weaker.push("noCheck");
  return weaker;
}

/**
 * `types` selects ambient packages, so an explicit list can silently drop
 * globals the package compiles against. A test config must either inherit
 * the base list or extend it with exactly "bun".
 */
function typesProblems(baseTypes: string[] | undefined, testTypes: unknown): string[] {
  if (testTypes === undefined) return [];
  const expected =
    baseTypes === undefined || baseTypes.includes("bun") || baseTypes.includes("bun-types")
      ? undefined
      : [...baseTypes, "bun"];
  if (expected !== undefined && JSON.stringify(testTypes) === JSON.stringify(expected)) return [];
  return [
    expected === undefined
      ? "types must be inherited from the package tsconfig.json (omit it)"
      : `types must be omitted or exactly ${JSON.stringify(expected)}`,
  ];
}

/**
 * Compares each package's effective tsconfig.json options in the working
 * tree with the same file at `rev` (extends chain resolved at `rev`).
 * Packages without a tsconfig.json at `rev` are new and exempt.
 */
export function baseConfigRegressions(root: string, rev: string, packages: string[]): string[] {
  const host = gitRevisionHost(root, rev);
  const problems: string[] = [];
  for (const pkg of packages) {
    const path = join(root, pkg, "tsconfig.json");
    if (!existsSync(path) || !host.fileExists(path)) continue;
    const before = parseConfig(path, host);
    const now = parseConfig(path);
    if (before.errors.length > 0) {
      problems.push(`${pkg}/tsconfig.json cannot be parsed at ${rev}: ${before.errors.join("; ")}`);
      continue;
    }
    for (const name of weakenedOptions(before.options, now.options)) {
      problems.push(`${pkg}/tsconfig.json weakens ${name} versus ${rev}`);
    }
  }
  return problems;
}

/**
 * Validates one package's tsconfig.test.json. Returns a list of problems;
 * empty means the config is canonical, at least as strict as the package
 * base, and covers every test file under `src`.
 */
export function validateTestConfig(root: string, packageDir: string): string[] {
  const dir = join(root, packageDir);
  const problems: string[] = [];
  const testPath = join(dir, TEST_TSCONFIG);
  const basePath = join(dir, "tsconfig.json");
  if (!existsSync(basePath)) {
    return [`no tsconfig.json for ${TEST_TSCONFIG} to extend`];
  }

  const raw = ts.readConfigFile(testPath, ts.sys.readFile);
  if (raw.error || typeof raw.config !== "object" || raw.config === null) {
    return [`${TEST_TSCONFIG} is not valid JSON`];
  }
  const config = raw.config as Record<string, unknown>;
  for (const key of Object.keys(config)) {
    if (!ALLOWED_TOP_LEVEL.has(key)) problems.push(`disallowed top-level key "${key}"`);
  }
  if (config.extends !== "./tsconfig.json") problems.push(`must extend "./tsconfig.json"`);
  const compilerOptions = (config.compilerOptions ?? {}) as Record<string, unknown>;
  for (const key of Object.keys(compilerOptions)) {
    if (!ALLOWED_COMPILER_OPTIONS.has(key))
      problems.push(`disallowed compilerOptions key "${key}"`);
  }

  if (JSON.stringify(config.include) !== JSON.stringify(["src"])) {
    problems.push(`include must be exactly ["src"]`);
  }
  const exclude = config.exclude ?? [];
  if (!Array.isArray(exclude) || exclude.some((entry) => !ALLOWED_EXCLUDES.has(entry as string))) {
    problems.push(`exclude may only list ${[...ALLOWED_EXCLUDES].join(", ")}`);
  }

  const test = parseConfig(testPath);
  const base = parseConfig(basePath);
  for (const error of [...test.errors, ...base.errors]) problems.push(`config error: ${error}`);

  if (test.options.noEmit !== true) problems.push("noEmit must be true");
  if (test.options.noCheck !== undefined) problems.push("noCheck is not allowed");
  for (const name of weakenedOptions(base.options, test.options)) {
    problems.push(`${name} is weaker than the package tsconfig.json`);
  }
  problems.push(...typesProblems(base.options.types, compilerOptions.types));

  const included = new Set(test.fileNames.map((file) => resolve(file)));
  for (const file of findTestFiles(join(dir, "src"))) {
    if (!included.has(resolve(file))) {
      problems.push(`does not include ${toPosix(relative(root, file))}`);
    }
  }
  return problems;
}

const DIAGNOSTIC = /^(.+?)\(\d+,\d+\): error TS\d+:/;
const GLOBAL_DIAGNOSTIC = /^error TS\d+:/;

/**
 * Parses `tsc --pretty false` output into per-file counts. `tsc` prints paths
 * relative to its cwd; diagnostics without a location (config errors) are
 * keyed on the package's test tsconfig so they still count.
 */
export function parseTscOutput(
  output: string,
  root: string,
  packageDir: string,
): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const line of output.split(/\r?\n/)) {
    let file: string | undefined;
    const match = DIAGNOSTIC.exec(line);
    if (match?.[1]) {
      const reported = match[1].replaceAll("\\", "/");
      file = toPosix(relative(root, resolve(root, packageDir, reported)));
    } else if (GLOBAL_DIAGNOSTIC.test(line)) file = `${packageDir}/${TEST_TSCONFIG}`;
    if (file) counts[file] = (counts[file] ?? 0) + 1;
  }
  return counts;
}

export function compare(baseline: Counts, current: Counts): Comparison {
  const increases: string[] = [];
  const decreases: string[] = [];
  const packages = new Set([...Object.keys(baseline), ...Object.keys(current)]);
  for (const pkg of [...packages].sort()) {
    const was = baseline[pkg] ?? {};
    const now = current[pkg] ?? {};
    const files = new Set([...Object.keys(was), ...Object.keys(now)]);
    for (const file of [...files].sort()) {
      const before = was[file] ?? 0;
      const after = now[file] ?? 0;
      if (after > before) increases.push(`${pkg}: ${file} ${before} -> ${after}`);
      else if (after < before) decreases.push(`${pkg}: ${file} ${before} -> ${after}`);
    }
  }
  return { increases, decreases };
}

export function serializeBaseline(current: Counts): string {
  const packages: Counts = {};
  for (const pkg of Object.keys(current).sort()) {
    const files: Record<string, number> = {};
    for (const file of Object.keys(current[pkg] ?? {}).sort()) {
      const count = current[pkg]?.[file] ?? 0;
      if (count > 0) files[file] = count;
    }
    packages[pkg] = files;
  }
  const baseline: Baseline = {
    description:
      "Known type errors in test files, per package and file. Counts may only go down. Regenerate with: bun scripts/check-test-types.ts --update",
    packages,
  };
  return `${JSON.stringify(baseline, null, 2)}\n`;
}

export function parseBaseline(text: string, label: string): Counts {
  const parsed = JSON.parse(text) as Partial<Baseline>;
  const packages = parsed.packages;
  if (!packages || typeof packages !== "object") {
    throw new Error(`${label}: missing "packages" object`);
  }
  for (const [pkg, files] of Object.entries(packages)) {
    for (const [file, count] of Object.entries(files ?? {})) {
      if (!Number.isInteger(count) || count < 0) {
        throw new Error(`${label}: ${pkg} ${file} has invalid count ${String(count)}`);
      }
    }
  }
  return packages;
}

export function readBaseline(path: string): Counts {
  if (!existsSync(path)) return {};
  return parseBaseline(readFileSync(path, "utf8"), path);
}

export interface TscResult {
  /** Exit status, or null when the process was killed by a signal. */
  code: number | null;
  signal?: NodeJS.Signals | null;
  output: string;
  durationMs: number;
}

export type TscRunner = (packageDir: string) => Promise<TscResult>;

// tsc's documented ExitStatus values that still mean "the compiler finished":
// 0 Success, 1 DiagnosticsPresent_OutputsSkipped, 2 DiagnosticsPresent_OutputsGenerated.
// Anything else (3 InvalidProject, 4 ProjectReferenceCycle, 134/137 from a
// crash or OOM kill, a signal) means the diagnostics list may be truncated.
const COMPLETE_EXIT_CODES = new Set([0, 1, 2]);

export function defaultTscRunner(
  root: string,
  tsc = join(root, "node_modules", ".bin", "tsc"),
): TscRunner {
  return (packageDir) =>
    new Promise((resolvePromise, reject) => {
      const started = performance.now();
      const child = spawn(tsc, ["-p", TEST_TSCONFIG, "--pretty", "false"], {
        cwd: join(root, packageDir),
        stdio: ["ignore", "pipe", "pipe"],
      });
      let output = "";
      child.stdout.on("data", (chunk) => {
        output += chunk;
      });
      child.stderr.on("data", (chunk) => {
        output += chunk;
      });
      child.on("error", reject);
      child.on("close", (code, signal) =>
        resolvePromise({ code, signal, output, durationMs: performance.now() - started }),
      );
    });
}

/**
 * Reads the baseline committed at `ref`. Returns null when `ref` is a valid
 * commit that has no baseline yet (the bootstrap case) and throws when `ref`
 * itself cannot be resolved, so a typo can never silently disable the check.
 */
export function readBaselineAtRef(root: string, ref: string): Counts | null {
  if (!/^[\w./~^-]+$/.test(ref) || ref.startsWith("-")) {
    throw new Error(`--base ${JSON.stringify(ref)} is not a plain git revision`);
  }
  if (git(root, "rev-parse", "--verify", "--quiet", `${ref}^{commit}`).status !== 0) {
    throw new Error(`--base ${ref} does not resolve to a commit`);
  }
  if (git(root, "cat-file", "-e", `${ref}:${BASELINE_PATH}`).status !== 0) return null;
  const shown = git(root, "show", `${ref}:${BASELINE_PATH}`);
  if (shown.status !== 0) throw new Error(`git show ${ref}:${BASELINE_PATH} failed`);
  return parseBaseline(shown.stdout, `${ref}:${BASELINE_PATH}`);
}

/** Budget increases from `base` to `head`, including new files with a positive budget. */
export function budgetIncreases(base: Counts, head: Counts): string[] {
  return compare(base, head).increases;
}

async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>) {
  const results: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const index = next++;
      results[index] = await fn(items[index] as T);
    }
  });
  await Promise.all(workers);
  return results;
}

export interface RunOptions {
  root: string;
  update?: boolean;
  /** Git revision whose committed baseline bounds this tree's baseline. */
  base?: string;
  concurrency?: number;
  runner?: TscRunner;
  log?: (line: string) => void;
}

export async function run(options: RunOptions): Promise<number> {
  const { root, update = false } = options;
  const log = options.log ?? ((line: string) => console.log(line));
  const runner = options.runner ?? defaultTscRunner(root);
  const concurrency = options.concurrency ?? Math.max(1, Math.min(8, availableParallelism()));
  const baselinePath = join(root, BASELINE_PATH);

  const { withConfig, missingConfig } = discoverPackages(root);
  let failed = false;
  for (const pkg of missingConfig) {
    log(`FAIL ${pkg}: has test files but no ${TEST_TSCONFIG}`);
    failed = true;
  }
  const checked: string[] = [];
  for (const pkg of withConfig) {
    const problems = validateTestConfig(root, pkg);
    for (const problem of problems) log(`FAIL ${pkg}/${TEST_TSCONFIG}: ${problem}`);
    if (problems.length > 0) failed = true;
    else checked.push(pkg);
  }

  const current: Counts = {};
  const results = await mapLimit(checked, concurrency, async (pkg) => ({
    pkg,
    ...(await runner(pkg)),
  }));
  for (const { pkg, code, signal, output, durationMs } of results) {
    const counts = parseTscOutput(output, root, pkg);
    const total = Object.values(counts).reduce((a, b) => a + b, 0);
    current[pkg] = counts;
    log(`${pkg}: ${total} error(s) in ${(durationMs / 1000).toFixed(1)}s`);
    if (signal || code === null || !COMPLETE_EXIT_CODES.has(code)) {
      const how = signal ? `was killed by ${signal}` : `exited ${String(code)}`;
      log(`FAIL ${pkg}: tsc ${how}; its diagnostics may be incomplete:\n${output.trim()}`);
      failed = true;
    } else if (code !== 0 && total === 0) {
      log(`FAIL ${pkg}: tsc exited ${code} without a parseable diagnostic:\n${output.trim()}`);
      failed = true;
    }
  }

  if (update) {
    if (failed) {
      log(`FAIL: not updating ${BASELINE_PATH} because the run is incomplete or invalid`);
      return 1;
    }
    writeFileSync(baselinePath, serializeBaseline(current));
    log(`Updated ${BASELINE_PATH}`);
    return 0;
  }

  const committed = readBaseline(baselinePath);
  if (options.base) {
    const base = readBaselineAtRef(root, options.base);
    const regressions = baseConfigRegressions(root, options.base, withConfig);
    for (const line of regressions) log(`FAIL ${line}`);
    if (regressions.length > 0) failed = true;
    if (base === null) {
      log(
        `${options.base} has no ${BASELINE_PATH}; accepting the committed baseline as the bootstrap`,
      );
    } else {
      const raised = budgetIncreases(base, committed);
      for (const line of raised) log(`FAIL baseline budget raised versus ${options.base}: ${line}`);
      if (raised.length > 0) failed = true;
    }
  }

  const { increases, decreases } = compare(committed, current);
  for (const line of increases) log(`FAIL new test type error(s): ${line}`);
  if (increases.length > 0) failed = true;
  if (decreases.length > 0) {
    for (const line of decreases) log(`improved: ${line}`);
    log(
      `Test type errors went down. Lower the baseline so they cannot come back: bun scripts/check-test-types.ts --update`,
    );
  }
  const total = Object.values(current)
    .flatMap((files) => Object.values(files))
    .reduce((a, b) => a + b, 0);
  log(
    `${failed ? "FAIL" : "OK"}: ${checked.length} package(s), ${total} baselined test type error(s)`,
  );
  return failed ? 1 : 0;
}

export function parseArgs(argv: string[]): { update: boolean; base?: string } {
  let update = false;
  let base: string | undefined;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--update") update = true;
    else if (arg === "--base") {
      base = argv[i + 1];
      i += 1;
      if (!base) throw new Error("--base requires a git revision");
    } else if (arg?.startsWith("--base=")) {
      base = arg.slice("--base=".length);
      if (!base) throw new Error("--base requires a git revision");
    } else throw new Error(`unknown argument ${JSON.stringify(arg)}`);
  }
  if (update && base !== undefined) throw new Error("--update and --base cannot be combined");
  return { update, base };
}

if (import.meta.main) {
  const root = resolve(import.meta.dir, "..");
  process.exit(await run({ root, ...parseArgs(process.argv.slice(2)) }));
}
