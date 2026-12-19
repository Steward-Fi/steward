/**
 * Fail CI when a `mock.module()` factory omits an export the code under test
 * imports, in the one place where the package test runner cannot notice.
 *
 * WHY
 * ---
 * Several packages preload a `test-preload.ts` (bunfig.toml `[test] preload`)
 * that imports real modules such as `@stwd/db` before the first test file loads. When
 * a test later calls `mock.module(specifier, factory)` for a module that is
 * already loaded, Bun patches the live module and every export the factory left
 * out keeps its real value. The suite passes, but the same file run without the
 * preload, or a loader that evaluates the mock first, crashes with
 * `SyntaxError: Export named 'X' not found`. #1041 fixed one such gap
 * (`tenant-cors-development` missing `hasPGLiteOverride`).
 *
 * APPROACH (runtime, not static)
 * ------------------------------
 * A static check would have to resolve which names every transitively imported
 * module pulls from the mocked specifier, minus whatever else the test mocks,
 * and would still guess at Bun's linking rules. Running the file is exact: Bun
 * itself links the mocked module against every importer. So this script:
 *   1. finds every workspace package whose bunfig.toml declares a test preload,
 *   2. follows static and literal dynamic imports through workspace sources and
 *      built `dist` files (node_modules and builtins are not followed),
 *   3. selects every workspace test file whose `mock.module("<specifier>")`
 *      resolves into one of those graphs. A computed import could load another
 *      workspace module, so also select all workspace mocks in that preload
 *      package, trading extra standalone runs for coverage,
 *   4. runs each selected file standalone with `bun test ./<file>` from the
 *      repository root, where no package bunfig.toml applies.
 * A missing factory export then fails with a message naming the file, the
 * mocked specifier and the export.
 *
 * Limits: mock.module calls need a literal specifier. A test that statically imports
 * the real module before mocking it masks its own gap in either mode; that is
 * a test-authoring bug this check does not claim to catch. TEST_FILE_GLOB only
 * covers `src/**`; a package bunfig `[test] root` could move discovery elsewhere.
 *
 * Cost: on this repository the selection is about 5 files. The computed
 * import fallback in step 3 is per preload package. For example, if it fires
 * in the api preload, selection widens to about 22 files (20 api, 1 proxy,
 * 1 webhooks), roughly 67s of serial standalone runs. Measured once, it was
 * 9 files for plugin-trading alone and 26 with every preload package firing.
 * That is acceptable for a CI gate, but expect a slower job when it fires.
 */
import { closeSync, existsSync, mkdtempSync, openSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, relative, resolve, sep } from "node:path";
import ts from "typescript";

export interface MockedFile {
  /** Repository-relative test file path. */
  file: string;
  /** Mocked specifiers selected for standalone checking. */
  specifiers: string[];
}

/**
 * The check cannot run at all, e.g. no usable temporary directory. The CLI
 * prints only this fixed message, never the stack or environment.
 */
export class CheckSetupError extends Error {}

export interface StandaloneFailure {
  file: string;
  message: string;
}

const TEST_FILE_GLOB = "src/**/*.{test,spec}.{ts,tsx}";
const SOURCE_FILE = /\.[cm]?[jt]sx?$/;
const MOCK_MODULE_CALL = /\bmock\.module\(\s*(["'`])([^"'`]+)\1/g;
const MISSING_EXPORT = /Export named '([^']+)' not found in module '([^']+)'/g;

function workspaceDirectories(rootDir: string): string[] {
  const manifest = JSON.parse(readFileSync(resolve(rootDir, "package.json"), "utf8")) as {
    workspaces?: string[];
  };
  if (!Array.isArray(manifest.workspaces)) {
    throw new Error("root package.json must declare a workspaces array");
  }
  const directories = new Set<string>();
  for (const workspace of manifest.workspaces) {
    for (const packageJson of new Bun.Glob(`${workspace}/package.json`).scanSync({
      cwd: rootDir,
    })) {
      directories.add(dirname(packageJson));
    }
  }
  return [...directories].sort();
}

/** Preload entry files declared by a workspace package's bunfig.toml. */
export function packagePreloads(rootDir: string, packageDir: string): string[] {
  const bunfig = resolve(rootDir, packageDir, "bunfig.toml");
  if (!existsSync(bunfig)) return [];
  // Top-level preload applies to `bun run`, not `bun test`. Verified locally on
  // Bun 1.4.0 (CI workflows pin bun-version "1.3"); re-probe after a Bun upgrade.
  const config = Bun.TOML.parse(readFileSync(bunfig, "utf8")) as { test?: { preload?: unknown } };
  const preload = config.test?.preload;
  if (preload === undefined) return [];
  const entries = Array.isArray(preload) ? preload : [preload];
  return entries.map((entry) => {
    if (typeof entry !== "string") throw new Error(`${bunfig}: expected a string in test.preload`);
    return resolve(rootDir, packageDir, entry);
  });
}

function isFollowable(path: string): boolean {
  return path.startsWith("/") && !path.includes("/node_modules/") && SOURCE_FILE.test(path);
}

function tryResolve(specifier: string, fromFile: string): string | undefined {
  try {
    return Bun.resolveSync(specifier, dirname(fromFile));
  } catch {
    // Prefer Bun's runtime entry (not a package's declaration file). For aliases
    // Bun.resolveSync misses, let TypeScript handle paths, baseUrl and extends.
    if (specifier.startsWith(".") || specifier.startsWith("/")) return undefined;
    const config = ts.findConfigFile(dirname(fromFile), ts.sys.fileExists);
    if (!config) return undefined;
    const { options } = ts.parseJsonConfigFileContent(
      ts.readConfigFile(config, ts.sys.readFile).config,
      { ...ts.sys, readDirectory: () => [] }, // Only compiler options, not the project file list.
      dirname(config),
    );
    if (!options.paths) return undefined;
    const target = ts.resolveModuleName(specifier, fromFile, options, ts.sys).resolvedModule;
    if (
      !target ||
      target.isExternalLibraryImport ||
      /\.d\.[cm]?ts$/.test(target.resolvedFileName)
    ) {
      return undefined;
    }
    return target.resolvedFileName;
  }
}

const transpilers = {
  ts: new Bun.Transpiler({ loader: "ts" }),
  tsx: new Bun.Transpiler({ loader: "tsx" }),
  js: new Bun.Transpiler({ loader: "js" }),
};

// Bun's scanImports includes literal import() calls but omits computed ones.
// Use syntax nodes to avoid widening selection for comments or string contents.
function hasComputedImport(node: ts.Node): boolean {
  if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
    return !ts.isStringLiteralLike(node.arguments[0]);
  }
  return ts.forEachChild(node, hasComputedImport) ?? false;
}

function scanImportPaths(file: string, source: string): string[] {
  const transpiler = file.endsWith(".tsx")
    ? transpilers.tsx
    : /\.[cm]?ts$/.test(file)
      ? transpilers.ts
      : transpilers.js;
  return transpiler.scanImports(source).map((entry) => entry.path);
}

/** Absolute paths of every module statically reachable from the entries. */
export function moduleGraph(
  entries: readonly string[],
  onComputedImport?: () => void,
): Set<string> {
  const seen = new Set<string>();
  const queue = [...entries];
  while (queue.length > 0) {
    const file = queue.pop();
    if (file === undefined || seen.has(file)) continue;
    seen.add(file);
    if (!isFollowable(file)) continue;
    const source = readFileSync(file, "utf8");
    if (
      onComputedImport &&
      /\bimport\s*[(/]/.test(source) &&
      hasComputedImport(ts.createSourceFile(file, source, ts.ScriptTarget.Latest))
    ) {
      onComputedImport();
    }
    for (const specifier of scanImportPaths(file, source)) {
      const target = tryResolve(specifier, file);
      if (target && !seen.has(target)) queue.push(target);
    }
  }
  return seen;
}

/** Test files whose module mocks target something a package preload loads. */
export function findPreloadMaskedMocks(rootDir: string): MockedFile[] {
  const packages = workspaceDirectories(rootDir);
  const workspaceRoots = packages.map((dir) => resolve(rootDir, dir) + sep);
  const graph = new Set<string>();
  const conservative = new Set<string>();
  for (const packageDir of packages) {
    const files = moduleGraph(packagePreloads(rootDir, packageDir), () =>
      conservative.add(packageDir),
    );
    for (const file of files) graph.add(file);
  }
  const found: MockedFile[] = [];
  for (const packageDir of packages) {
    const cwd = resolve(rootDir, packageDir);
    for (const relativeFile of new Bun.Glob(TEST_FILE_GLOB).scanSync({ cwd })) {
      const file = resolve(cwd, relativeFile);
      const source = readFileSync(file, "utf8");
      const specifiers = new Set<string>();
      for (const [, , specifier] of source.matchAll(MOCK_MODULE_CALL)) {
        const target = tryResolve(specifier, file);
        if (!target || !isFollowable(target)) continue;
        if (
          graph.has(target) ||
          (conservative.has(packageDir) && workspaceRoots.some((dir) => target.startsWith(dir)))
        ) {
          specifiers.add(specifier);
        }
      }
      if (specifiers.size > 0) {
        found.push({ file: relative(rootDir, file), specifiers: [...specifiers].sort() });
      }
    }
  }
  return found.sort((left, right) => left.file.localeCompare(right.file));
}

/** `exit N` or `signal SIGX` for a finished child, for failure messages. */
export function exitStatus(exitCode: number | null, signalCode: string | null): string {
  if (signalCode) return `signal ${signalCode}`;
  return exitCode === null ? "unknown exit status" : `exit ${exitCode}`;
}

/** Turn a failed standalone run into a message naming the missing exports. */
export function describeStandaloneFailure(
  rootDir: string,
  mocked: MockedFile,
  output: string,
  status?: string,
): string {
  const file = resolve(rootDir, mocked.file);
  const targets = mocked.specifiers.map((specifier) => ({
    specifier,
    path: tryResolve(specifier, file),
  }));
  const missing = new Set<string>();
  const mocks = new Set<string>();
  for (const [, name, module] of output.matchAll(MISSING_EXPORT)) {
    const path = tryResolve(module, file);
    if (!path) continue;
    const target = targets.find((entry) => entry.path === path);
    if (!target) continue;
    mocks.add(`"${target.specifier}"`);
    missing.add(`'${name}' (from ${relative(rootDir, path)})`);
  }
  const suffix = status ? ` (${status})` : "";
  if (missing.size > 0) {
    return `${mocked.file}: mock.module(${[...mocks].join(", ")}) factory omits export ${[...missing].join(", ")} that the code under test imports. The package preload masks this; add the export to the factory or spread the real module.${suffix}`;
  }
  const trimmed = output.trim();
  if (trimmed === "") return `${mocked.file}: standalone run failed: no output${suffix}`;
  const lines = trimmed.split("\n");
  const firstError = lines.find((line) => /^\s*\w*error:/i.test(line));
  return `${mocked.file}: standalone run failed: ${firstError?.trim() ?? lines.slice(-20).join("\n")}${suffix}`;
}

/** Command for one standalone run; injectable so tests can simulate a killed child. */
export type StandaloneCommand = (mocked: MockedFile) => string[];

const bunTestCommand: StandaloneCommand = (mocked) => [
  "bun",
  "test",
  "--timeout",
  "30000",
  `./${mocked.file}`,
];

export async function runStandalone(
  rootDir: string,
  mocked: MockedFile,
  command: StandaloneCommand = bunTestCommand,
  timeout = 300_000,
): Promise<StandaloneFailure | undefined> {
  // Descendants can keep pipes open after the direct child is killed. Regular
  // files let us collect diagnostics at child exit without waiting for EOF.
  let dir: string;
  try {
    dir = mkdtempSync(resolve(tmpdir(), "steward-mock-output-"));
  } catch (error) {
    // Only a plain errno name is safe to print; anything else stays generic.
    const code = (error as NodeJS.ErrnoException).code;
    throw new CheckSetupError(
      `check-module-mocks: cannot create a temporary output directory (${typeof code === "string" && /^E[A-Z]+$/.test(code) ? code : "unknown error"}); set TMPDIR to a writable directory`,
    );
  }
  const stdout = resolve(dir, "stdout");
  const stderr = resolve(dir, "stderr");
  const handles: number[] = [];
  try {
    handles.push(openSync(stdout, "wx"));
    handles.push(openSync(stderr, "wx"));
    const proc = Bun.spawn(command(mocked), {
      cwd: rootDir,
      stdin: "ignore",
      timeout,
      killSignal: "SIGKILL",
      stdout: handles[0],
      stderr: handles[1],
      env: { ...process.env, NO_COLOR: "1" },
    });
    const code = await proc.exited;
    // A signal-terminated child is a failure even if its exit code reads as 0.
    if (code === 0 && proc.signalCode === null) return undefined;
    return {
      file: mocked.file,
      message: describeStandaloneFailure(
        rootDir,
        mocked,
        readFileSync(stdout, "utf8") + readFileSync(stderr, "utf8"),
        exitStatus(proc.exitCode, proc.signalCode),
      ),
    };
  } finally {
    for (const handle of handles) closeSync(handle);
    rmSync(dir, { recursive: true, force: true });
  }
}

export async function checkModuleMocks(
  rootDir = resolve(import.meta.dir, ".."),
): Promise<StandaloneFailure[]> {
  if (existsSync(resolve(rootDir, "bunfig.toml"))) {
    throw new Error("a repository-root bunfig.toml would apply to standalone runs; refusing");
  }
  const mockedFiles = findPreloadMaskedMocks(rootDir);
  const failures: StandaloneFailure[] = [];
  for (const mocked of mockedFiles) {
    const failure = await runStandalone(rootDir, mocked);
    console.log(`  ${failure ? "FAIL" : "PASS"} ${mocked.file} [${mocked.specifiers.join(", ")}]`);
    if (failure) failures.push(failure);
  }
  if (failures.length === 0) {
    console.log(
      `module mocks: ${mockedFiles.length} preload-masked test file(s) pass standalone without the preload`,
    );
  }
  return failures;
}

if (import.meta.main) {
  let failed: boolean;
  try {
    const failures = await checkModuleMocks();
    for (const failure of failures)
      console.error(`::error file=${failure.file}::${failure.message}`);
    failed = failures.length > 0;
  } catch (error) {
    if (!(error instanceof CheckSetupError)) throw error;
    console.error(error.message);
    failed = true;
  }
  if (failed) process.exit(1);
}
