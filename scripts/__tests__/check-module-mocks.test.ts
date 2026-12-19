import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
  checkModuleMocks,
  describeStandaloneFailure,
  findPreloadMaskedMocks,
  packagePreloads,
  runStandalone,
} from "../check-module-mocks";

const roots: string[] = [];

afterAll(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true });
});

function writeTree(root: string, files: Record<string, string>): void {
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), content);
  }
}

/**
 * A two-package workspace: `pkg` preloads `dep`, and the code under test
 * imports both `real` and `extra` from it. `other` has no preload.
 */
function fixture(mockFactory: string, extra: Record<string, string> = {}): string {
  const root = mkdtempSync(join(tmpdir(), "steward-module-mocks-"));
  roots.push(root);
  writeTree(root, {
    "package.json": JSON.stringify({ private: true, workspaces: ["packages/*"] }),
    "packages/pkg/package.json": JSON.stringify({ name: "pkg", private: true }),
    "packages/pkg/bunfig.toml": '[test]\npreload = ["./test-preload.ts"]\n',
    "packages/pkg/test-preload.ts": 'import { real } from "./src/dep";\nvoid real;\n',
    "packages/pkg/src/dep.ts":
      'export const real = () => "real";\nexport const extra = () => "extra";\n',
    "packages/pkg/src/unmocked.ts": 'export const unmocked = () => "unmocked";\n',
    "packages/pkg/src/subject.ts": [
      'import { extra, real } from "./dep";',
      "export const run = () => `${real()}:${extra()}`;",
      "",
    ].join("\n"),
    "packages/pkg/src/__tests__/subject.test.ts": [
      'import { expect, mock, test } from "bun:test";',
      ...(mockFactory.includes("actual")
        ? ['const actual = { ...(await import("../dep")) };']
        : []),
      `mock.module("../dep", ${mockFactory});`,
      'const { run } = await import("../subject");',
      'test("runs", () => { expect(typeof run()).toBe("string"); });',
      "",
    ].join("\n"),
    "packages/other/package.json": JSON.stringify({ name: "other", private: true }),
    "packages/other/src/lib.ts": "export const lib = 1;\n",
    "packages/other/src/__tests__/lib.test.ts": [
      'import { expect, mock, test } from "bun:test";',
      'mock.module("../lib", () => ({ lib: 2 }));',
      'test("ok", async () => { expect((await import("../lib")).lib).toBe(2); });',
      "",
    ].join("\n"),
    ...extra,
  });
  return root;
}

// A hung preload can block the nested runner before its own test timer starts.
function expectMaskedPass(root: string, ...args: string[]): void {
  const masked = Bun.spawnSync(["bun", "test", ...args], {
    cwd: join(root, "packages/pkg"),
    env: { ...process.env, NO_COLOR: "1" },
    stdin: "ignore",
    timeout: 20_000,
    killSignal: "SIGKILL",
  });
  expect(masked.exitedDueToTimeout ?? false).toBe(false);
  expect(masked.signalCode ?? null).toBeNull();
  expect(masked.exitCode).toBe(0);
}

const COMPLETE = '() => ({ real: () => "mock", extra: () => "mock" })';
const INCOMPLETE = '() => ({ real: () => "mock" })';
// The capture-then-spread pattern used in the repository (see
// webhook-dispatch.test.ts). Spreading from inside the factory hangs Bun.
const SPREAD = '() => ({ ...actual, real: () => "mock" })';

describe("module mock export check", () => {
  test("reads preload entries from a package bunfig.toml", () => {
    const root = fixture(COMPLETE);
    expect(packagePreloads(root, "packages/pkg")).toEqual([
      join(root, "packages/pkg/test-preload.ts"),
    ]);
    expect(packagePreloads(root, "packages/other")).toEqual([]);
  });

  test("a scalar test preload masks an incomplete factory", async () => {
    const root = fixture(INCOMPLETE, {
      "packages/pkg/bunfig.toml": '[test]\npreload = "./test-preload.ts"\n',
    });
    expectMaskedPass(root);
    expect(await checkModuleMocks(root)).toHaveLength(1);
  });

  test("reads inline test tables, ignoring runtime and unrelated preload keys", () => {
    const root = fixture(COMPLETE, {
      "packages/pkg/bunfig.toml": [
        'preload = ["./runtime.ts"]',
        'test = { preload = ["./test-preload.ts"] }',
      ].join("\n"),
      "packages/other/bunfig.toml": '[other]\npreload = ["./other.ts"]',
    });
    expect(packagePreloads(root, "packages/pkg")).toEqual([
      join(root, "packages/pkg/test-preload.ts"),
    ]);
    expect(packagePreloads(root, "packages/other")).toEqual([]);
  });

  test("a literal aliased import masks a mock of the same target under another alias", async () => {
    const file = "packages/pkg/src/__tests__/subject.test.ts";
    const root = fixture(INCOMPLETE, {
      "packages/pkg/tsconfig.json": JSON.stringify({
        compilerOptions: { paths: { "@alias/*": ["./src/*"], "@dep": ["./src/dep.ts"] } },
      }),
      "packages/pkg/test-preload.ts": 'await import("@alias/dep");',
    });
    const testPath = join(root, file);
    writeFileSync(testPath, readFileSync(testPath, "utf8").replace("../dep", "@dep"));
    expectMaskedPass(root);
    const failures = await checkModuleMocks(root);
    expect(failures).toHaveLength(1);
    expect(failures[0].message).toContain(`mock.module("@dep") factory omits export 'extra'`);
  });

  test("falls back to tsconfig-relative paths when Bun.resolveSync misses aliases", () => {
    const file = "packages/pkg/src/__tests__/subject.test.ts";
    const root = fixture(COMPLETE, {
      "packages/pkg/tsconfig.json": JSON.stringify({
        compilerOptions: { paths: { "@alias/*": ["src/*"], "@dep": ["src/dep.ts"] } },
      }),
      "packages/pkg/test-preload.ts": 'await import("@alias/dep");',
      [file]: `import { mock } from "bun:test"; mock.module("@dep", ${COMPLETE});`,
      "packages/pkg/src/miss.test.ts": `mock.module("@alias/unmocked", ${COMPLETE});`,
    });
    expect(findPreloadMaskedMocks(root)).toEqual([{ file, specifiers: ["@dep"] }]);
  });

  test("a computed import widens selection only in its preload package", () => {
    const root = fixture(COMPLETE, {
      "packages/pkg/test-preload.ts": 'import "./src/bootstrap";',
      "packages/pkg/src/bootstrap.ts": 'const path = "./dep"; await import(path);',
      "packages/pkg/src/extra.test.ts": `mock.module("./unmocked", ${COMPLETE});`,
      "packages/pkg/src/builtin.test.ts": 'mock.module("node:fs", () => ({}));',
      "support.ts": "export const value = 1;",
      "packages/pkg/src/external.test.ts": 'mock.module("../../../support", () => ({}));',
      "packages/other/bunfig.toml": '[test]\npreload = ["./init.ts"]',
      "packages/other/init.ts": "// await import(path)",
    });
    expect(findPreloadMaskedMocks(root).map((entry) => entry.specifiers)).toEqual([
      ["../dep"],
      ["./unmocked"],
    ]);
  });

  test("selects only mocks of modules a preload loads", () => {
    const root = fixture(COMPLETE, {
      "packages/pkg/src/__tests__/unmocked.test.ts": [
        'import { mock, test } from "bun:test";',
        'mock.module("../unmocked", () => ({ unmocked: () => "x" }));',
        'mock.module("node:dns/promises", () => ({}));',
        'test("ok", () => {});',
        "",
      ].join("\n"),
    });
    expect(findPreloadMaskedMocks(root)).toEqual([
      { file: "packages/pkg/src/__tests__/subject.test.ts", specifiers: ["../dep"] },
    ]);
  });

  test("follows the preload graph transitively", () => {
    const root = fixture(COMPLETE, {
      "packages/pkg/test-preload.ts": 'import "./src/bootstrap";\n',
      "packages/pkg/src/bootstrap.ts": 'export { real } from "./dep";\n',
    });
    expect(findPreloadMaskedMocks(root).map((entry) => entry.specifiers)).toEqual([["../dep"]]);
  });

  test("a complete factory passes standalone", async () => {
    const root = fixture(COMPLETE);
    expect(await checkModuleMocks(root)).toEqual([]);
  });

  test("a factory that spreads the real module passes standalone", async () => {
    const root = fixture(SPREAD);
    expect(await checkModuleMocks(root)).toEqual([]);
  });

  test("the package runner masks an incomplete factory that the standalone run catches", async () => {
    const root = fixture(INCOMPLETE);
    expectMaskedPass(root, "src/__tests__/subject.test.ts");

    const failures = await checkModuleMocks(root);
    expect(failures).toHaveLength(1);
    expect(failures[0].file).toBe("packages/pkg/src/__tests__/subject.test.ts");
    expect(failures[0].message).toContain("packages/pkg/src/__tests__/subject.test.ts");
    expect(failures[0].message).toContain('mock.module("../dep")');
    expect(failures[0].message).toContain("'extra' (from packages/pkg/src/dep.ts)");
    expect(failures[0].message).toEndWith("(exit 1)");
  });

  test("a missing export from a different module is a standalone failure", async () => {
    const root = fixture(COMPLETE, {
      "packages/pkg/src/subject.ts":
        'import { absent } from "./unmocked"; export const run = absent;',
    });
    const failures = await checkModuleMocks(root);
    expect(failures).toHaveLength(1);
    expect(failures[0].message).toContain(
      "standalone run failed: SyntaxError: Export named 'absent'",
    );
    expect(failures[0].message).toContain("unmocked.ts");
    expect(failures[0].message).not.toContain("factory omits");
  });

  test("other standalone failures are reported with their first error line", async () => {
    const root = fixture(COMPLETE);
    const file = "packages/pkg/src/__tests__/subject.test.ts";
    writeFileSync(
      join(root, file),
      `${readFileSync(join(root, file), "utf8")}test("boom", () => { throw new Error("boom-marker"); });\n`,
    );
    const failure = await runStandalone(root, { file, specifiers: ["../dep"] });
    expect(failure?.message).toContain("standalone run failed: error: boom-marker");
    expect(failure?.message).toEndWith("(exit 1)");
    expect(failure?.message).not.toContain("factory omits");
  });

  test("a stalled standalone run is killed and names the file", async () => {
    const mocked = { file: "packages/pkg/src/stalled.test.ts", specifiers: ["../dep"] };
    const failure = await runStandalone(fixture(COMPLETE), mocked, () => ["sleep", "60"], 100);
    expect(failure?.message).toBe(
      `${mocked.file}: standalone run failed: no output (signal SIGKILL)`,
    );
  });

  test("a grandchild holding output open cannot extend the standalone deadline", async () => {
    const root = fixture(COMPLETE);
    const mocked = { file: "stalled.test.ts", specifiers: [] };
    const start = performance.now();
    const failure = await runStandalone(
      root,
      mocked,
      () => ["bash", "-c", "sleep 5 & echo started >&2; wait"],
      500,
    );
    expect(performance.now() - start).toBeLessThan(3000);
    expect(failure?.message).toBe(
      "stalled.test.ts: standalone run failed: started (signal SIGKILL)",
    );
  });

  test("a standalone run killed without output fails with its exit status", async () => {
    const root = fixture(COMPLETE);
    const mocked = { file: "packages/pkg/src/__tests__/subject.test.ts", specifiers: ["../dep"] };
    const killed = await runStandalone(root, mocked, () => ["sh", "-c", "kill -9 $$"]);
    expect(killed?.file).toBe(mocked.file);
    expect(killed?.message).toBe(
      `${mocked.file}: standalone run failed: no output (signal SIGKILL)`,
    );

    const exited = await runStandalone(root, mocked, () => ["sh", "-c", "exit 137"]);
    expect(exited?.message).toBe(`${mocked.file}: standalone run failed: no output (exit 137)`);
  });

  test("standalone failures with output also report the exit status", () => {
    const message = describeStandaloneFailure(
      fixture(COMPLETE),
      { file: "packages/pkg/src/x.test.ts", specifiers: ["./dep"] },
      "noise\nerror: boom\n",
      "exit 1",
    );
    expect(message).toBe("packages/pkg/src/x.test.ts: standalone run failed: error: boom (exit 1)");
  });

  test("describes multiple missing exports once each", () => {
    const root = fixture(COMPLETE);
    const output = [
      `SyntaxError: Export named 'a' not found in module '${root}/packages/pkg/src/dep.ts'.`,
      `SyntaxError: Export named 'a' not found in module '${root}/packages/pkg/src/dep.ts'.`,
      "SyntaxError: Export named 'b' not found in module './dep'.",
    ].join("\n");
    const message = describeStandaloneFailure(
      root,
      { file: "packages/pkg/src/x.test.ts", specifiers: ["./unmocked", "./dep"] },
      output,
    );
    expect(message).toBe(
      "packages/pkg/src/x.test.ts: mock.module(\"./dep\") factory omits export 'a' (from packages/pkg/src/dep.ts), 'b' (from packages/pkg/src/dep.ts) that the code under test imports. The package preload masks this; add the export to the factory or spread the real module.",
    );
  });

  test("a missing-export diagnostic also reports the exit status", () => {
    const root = fixture(COMPLETE);
    const message = describeStandaloneFailure(
      root,
      { file: "packages/pkg/src/x.test.ts", specifiers: ["./dep"] },
      `SyntaxError: Export named 'a' not found in module '${root}/packages/pkg/src/dep.ts'.`,
      "exit 1",
    );
    expect(message).toBe(
      "packages/pkg/src/x.test.ts: mock.module(\"./dep\") factory omits export 'a' (from packages/pkg/src/dep.ts) that the code under test imports. The package preload masks this; add the export to the factory or spread the real module. (exit 1)",
    );
  });

  test("an unusable TMPDIR fails on one line without a stack", () => {
    const root = fixture(COMPLETE);
    const missing = join(root, "no-such-tmpdir");
    const message =
      "check-module-mocks: cannot create a temporary output directory (ENOENT); set TMPDIR to a writable directory";
    // The CLI checks this repository; it must stop at the first output directory.
    const cli = Bun.spawnSync(["bun", "scripts/check-module-mocks.ts"], {
      cwd: join(import.meta.dir, "../.."),
      env: { ...process.env, TMPDIR: missing },
      timeout: 60_000,
      killSignal: "SIGKILL",
    });
    expect(cli.exitCode).toBe(1);
    expect(cli.stdout.toString()).toBe("");
    expect(cli.stderr.toString()).toBe(`${message}\n`);
  });

  test("refuses to run under a repository-root bunfig.toml", async () => {
    const root = fixture(COMPLETE, { "bunfig.toml": "[test]\n" });
    await expect(checkModuleMocks(root)).rejects.toThrow("repository-root bunfig.toml");
  });

  test("the repository selects the known @stwd/db mocks and limits additions to preload packages", () => {
    const root = join(import.meta.dir, "../..");
    const selected = findPreloadMaskedMocks(root);
    const known = [
      "packages/api/src/__tests__/tenant-cors-development.test.ts",
      "packages/api/src/__tests__/tenant-cors-preflight-cache.test.ts",
      "packages/api/src/__tests__/webhook-dispatch.test.ts",
      "packages/proxy/src/__tests__/zz-proxy-spend-limit.test.ts",
      "packages/webhooks/src/__tests__/persistent-queue.test.ts",
    ];
    for (const file of known) {
      expect(selected.find((entry) => entry.file === file)?.specifiers).toContain("@stwd/db");
    }
    // Proxy and webhooks mock the same preloaded module from outside preload packages.
    for (const { file } of selected) {
      if (known.includes(file)) continue;
      expect(packagePreloads(root, file.split("/src/")[0]).length).toBeGreaterThan(0);
    }
  });
});
