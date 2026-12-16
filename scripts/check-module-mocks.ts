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
 *   2. computes the static import graph of each preload (workspace sources and
 *      built `dist` files; node_modules and builtins are not followed),
 *   3. selects every workspace test file whose `mock.module("<specifier>")`
 *      resolves into one of those graphs, i.e. every mock the preload can mask,
 *   4. runs each selected file standalone with `bun test ./<file>` from the
 *      repository root, where no package bunfig.toml applies.
 * A missing factory export then fails with a message naming the file, the
 * mocked specifier and the export.
 *
 * Limits: mocks of modules outside the preload graphs are already exact under
 * the package runner and are not re-run here. A test that statically imports
 * the real module before mocking it masks its own gap in either mode; that is
 * a test-authoring bug this check does not claim to catch.
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";

export interface MockedFile {
  /** Repository-relative test file path. */
  file: string;
  /** Mocked specifiers in that file that resolve into a preload graph. */
  specifiers: string[];
}

export interface StandaloneFailure {
  file: string;
  message: string;
}

const TEST_FILE_GLOB = "src/**/*.{test,spec}.{ts,tsx}";
const SOURCE_FILE = /\.[cm]?[jt]sx?$/;
const MOCK_MODULE_CALL = /\bmock\.module\(\s*(["'`])([^"'`]+)\1/g;
const PRELOAD_LINE = /^\s*preload\s*=\s*\[([^\]]*)\]/m;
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
  const match = PRELOAD_LINE.exec(readFileSync(bunfig, "utf8"));
  if (!match) return [];
  return [...match[1].matchAll(/["']([^"']+)["']/g)].map(([, entry]) =>
    resolve(rootDir, packageDir, entry),
  );
}

function isFollowable(path: string): boolean {
  return path.startsWith("/") && !path.includes("/node_modules/") && SOURCE_FILE.test(path);
}

function tryResolve(specifier: string, fromFile: string): string | undefined {
  try {
    return Bun.resolveSync(specifier, dirname(fromFile));
  } catch {
    return undefined;
  }
}

const transpilers = {
  ts: new Bun.Transpiler({ loader: "ts" }),
  tsx: new Bun.Transpiler({ loader: "tsx" }),
  js: new Bun.Transpiler({ loader: "js" }),
};

function scanImportPaths(file: string): string[] {
  const transpiler = file.endsWith(".tsx")
    ? transpilers.tsx
    : /\.[cm]?ts$/.test(file)
      ? transpilers.ts
      : transpilers.js;
  return transpiler.scanImports(readFileSync(file, "utf8")).map((entry) => entry.path);
}

/** Absolute paths of every module statically reachable from the entries. */
export function moduleGraph(entries: readonly string[]): Set<string> {
  const seen = new Set<string>();
  const queue = [...entries];
  while (queue.length > 0) {
    const file = queue.pop();
    if (file === undefined || seen.has(file)) continue;
    seen.add(file);
    if (!isFollowable(file)) continue;
    for (const specifier of scanImportPaths(file)) {
      const target = tryResolve(specifier, file);
      if (target && !seen.has(target)) queue.push(target);
    }
  }
  return seen;
}

/** Test files whose module mocks target something a package preload loads. */
export function findPreloadMaskedMocks(rootDir: string): MockedFile[] {
  const packages = workspaceDirectories(rootDir);
  const preloads = packages.flatMap((packageDir) => packagePreloads(rootDir, packageDir));
  const graph = moduleGraph(preloads);
  const found: MockedFile[] = [];
  for (const packageDir of packages) {
    const cwd = resolve(rootDir, packageDir);
    for (const relativeFile of new Bun.Glob(TEST_FILE_GLOB).scanSync({ cwd })) {
      const file = resolve(cwd, relativeFile);
      const source = readFileSync(file, "utf8");
      const specifiers = new Set<string>();
      for (const [, , specifier] of source.matchAll(MOCK_MODULE_CALL)) {
        const target = tryResolve(specifier, file);
        if (target && isFollowable(target) && graph.has(target)) specifiers.add(specifier);
      }
      if (specifiers.size > 0) {
        found.push({ file: relative(rootDir, file), specifiers: [...specifiers].sort() });
      }
    }
  }
  return found.sort((left, right) => left.file.localeCompare(right.file));
}

/** Turn a failed standalone run into a message naming the missing exports. */
export function describeStandaloneFailure(
  rootDir: string,
  mocked: MockedFile,
  output: string,
): string {
  const missing = [...output.matchAll(MISSING_EXPORT)].map(
    ([, name, module]) => `'${name}' (from ${relative(rootDir, module)})`,
  );
  const mocks = mocked.specifiers.map((specifier) => `"${specifier}"`).join(", ");
  if (missing.length > 0) {
    return `${mocked.file}: mock.module(${mocks}) factory omits export ${[...new Set(missing)].join(", ")} that the code under test imports. The package preload masks this; add the export to the factory or spread the real module.`;
  }
  const tail = output.trimEnd().split("\n").slice(-20).join("\n");
  return `${mocked.file}: fails when run standalone from the repository root (mocks ${mocks}), so its module mocks may depend on the package preload.\n${tail}`;
}

export async function runStandalone(
  rootDir: string,
  mocked: MockedFile,
): Promise<StandaloneFailure | undefined> {
  const proc = Bun.spawn(["bun", "test", "--timeout", "30000", `./${mocked.file}`], {
    cwd: rootDir,
    stdout: "pipe",
    stderr: "pipe",
    env: { ...process.env, NO_COLOR: "1" },
  });
  const [stdout, stderr, code] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  if (code === 0) return undefined;
  return {
    file: mocked.file,
    message: describeStandaloneFailure(rootDir, mocked, `${stdout}${stderr}`),
  };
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
  const failures = await checkModuleMocks();
  for (const failure of failures) console.error(`::error file=${failure.file}::${failure.message}`);
  if (failures.length > 0) process.exit(1);
}
