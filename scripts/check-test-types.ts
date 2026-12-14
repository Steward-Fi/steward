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
 *   (a file missing from the baseline has a budget of 0), or
 * - a package with test files has no `tsconfig.test.json`, or
 * - `tsc` exits non-zero without reporting a parseable diagnostic.
 *
 * Counts that go down pass with a reminder to lower the baseline. Run with
 * `--update` to rewrite the baseline from the current results.
 *
 * Run after `bun run typecheck`: workspace dependencies resolve through built
 * `dist` types exactly as in the package builds.
 */
import { spawn } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { join, relative, resolve, sep } from "node:path";

export const BASELINE_PATH = "scripts/test-typecheck-baseline.json";
export const TEST_TSCONFIG = "tsconfig.test.json";
const PACKAGE_ROOTS = ["packages", "packages/examples"] as const;
const TEST_FILE_PATTERN = /\.(test|spec)\.tsx?$/;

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

function hasTestFile(dir: string): boolean {
  if (!existsSync(dir)) return false;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === "dist") continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (hasTestFile(full)) return true;
    } else if (TEST_FILE_PATTERN.test(entry.name)) {
      return true;
    }
  }
  return false;
}

/** Workspace packages (repo-relative dirs) that contain test files under src. */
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
      else if (existsSync(join(dir, "tsconfig.json")) && hasTestFile(join(dir, "src"))) {
        missingConfig.push(rel);
      }
    }
  }
  return { withConfig, missingConfig };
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
    if (match?.[1]) file = toPosix(relative(root, resolve(root, packageDir, match[1])));
    else if (GLOBAL_DIAGNOSTIC.test(line)) file = `${packageDir}/${TEST_TSCONFIG}`;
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

export function readBaseline(path: string): Counts {
  if (!existsSync(path)) return {};
  const parsed = JSON.parse(readFileSync(path, "utf8")) as Partial<Baseline>;
  const packages = parsed.packages;
  if (!packages || typeof packages !== "object") {
    throw new Error(`${path}: missing "packages" object`);
  }
  for (const [pkg, files] of Object.entries(packages)) {
    for (const [file, count] of Object.entries(files ?? {})) {
      if (!Number.isInteger(count) || count < 0) {
        throw new Error(`${path}: ${pkg} ${file} has invalid count ${String(count)}`);
      }
    }
  }
  return packages;
}

export type TscRunner = (
  packageDir: string,
) => Promise<{ code: number; output: string; durationMs: number }>;

export function defaultTscRunner(root: string): TscRunner {
  const tsc = join(root, "node_modules", ".bin", "tsc");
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
      child.on("close", (code) =>
        resolvePromise({ code: code ?? 1, output, durationMs: performance.now() - started }),
      );
    });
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

  const current: Counts = {};
  const results = await mapLimit(withConfig, concurrency, async (pkg) => ({
    pkg,
    ...(await runner(pkg)),
  }));
  for (const { pkg, code, output, durationMs } of results) {
    const counts = parseTscOutput(output, root, pkg);
    const total = Object.values(counts).reduce((a, b) => a + b, 0);
    current[pkg] = counts;
    log(`${pkg}: ${total} error(s) in ${(durationMs / 1000).toFixed(1)}s`);
    if (code !== 0 && total === 0) {
      log(`FAIL ${pkg}: tsc exited ${code} without a parseable diagnostic:\n${output.trim()}`);
      failed = true;
    }
  }

  if (update) {
    writeFileSync(baselinePath, serializeBaseline(current));
    log(`Updated ${BASELINE_PATH}`);
    return failed ? 1 : 0;
  }

  const { increases, decreases } = compare(readBaseline(baselinePath), current);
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
    `${failed ? "FAIL" : "OK"}: ${withConfig.length} package(s), ${total} baselined test type error(s)`,
  );
  return failed ? 1 : 0;
}

if (import.meta.main) {
  const root = resolve(import.meta.dir, "..");
  process.exit(await run({ root, update: process.argv.includes("--update") }));
}
