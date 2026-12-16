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
    const masked = Bun.spawnSync(["bun", "test", "src/__tests__/subject.test.ts"], {
      cwd: join(root, "packages/pkg"),
      env: { ...process.env, NO_COLOR: "1" },
    });
    expect(masked.exitCode).toBe(0);

    const failures = await checkModuleMocks(root);
    expect(failures).toHaveLength(1);
    expect(failures[0].file).toBe("packages/pkg/src/__tests__/subject.test.ts");
    expect(failures[0].message).toContain("packages/pkg/src/__tests__/subject.test.ts");
    expect(failures[0].message).toContain('mock.module("../dep")');
    expect(failures[0].message).toContain("'extra' (from packages/pkg/src/dep.ts)");
  });

  test("other standalone failures are reported with the output tail", async () => {
    const root = fixture(COMPLETE);
    const file = "packages/pkg/src/__tests__/subject.test.ts";
    writeFileSync(
      join(root, file),
      `${readFileSync(join(root, file), "utf8")}test("boom", () => { throw new Error("boom-marker"); });\n`,
    );
    const failure = await runStandalone(root, { file, specifiers: ["../dep"] });
    expect(failure?.message).toContain("fails when run standalone");
    expect(failure?.message).toContain("boom-marker");
  });

  test("describes multiple missing exports once each", () => {
    const output = [
      "SyntaxError: Export named 'a' not found in module '/repo/packages/db/src/index.ts'.",
      "SyntaxError: Export named 'a' not found in module '/repo/packages/db/src/index.ts'.",
      "SyntaxError: Export named 'b' not found in module '/repo/packages/db/src/index.ts'.",
    ].join("\n");
    const message = describeStandaloneFailure(
      "/repo",
      { file: "packages/api/x.test.ts", specifiers: ["@stwd/db"] },
      output,
    );
    expect(message).toBe(
      "packages/api/x.test.ts: mock.module(\"@stwd/db\") factory omits export 'a' (from packages/db/src/index.ts), 'b' (from packages/db/src/index.ts) that the code under test imports. The package preload masks this; add the export to the factory or spread the real module.",
    );
  });

  test("refuses to run under a repository-root bunfig.toml", async () => {
    const root = fixture(COMPLETE, { "bunfig.toml": "[test]\n" });
    await expect(checkModuleMocks(root)).rejects.toThrow("repository-root bunfig.toml");
  });

  test("the repository selects every @stwd/db mock and nothing outside preload graphs", () => {
    const selected = findPreloadMaskedMocks(join(import.meta.dir, "../.."));
    expect(selected).toEqual([
      {
        file: "packages/api/src/__tests__/tenant-cors-development.test.ts",
        specifiers: ["@stwd/db"],
      },
      {
        file: "packages/api/src/__tests__/tenant-cors-preflight-cache.test.ts",
        specifiers: ["@stwd/db"],
      },
      { file: "packages/api/src/__tests__/webhook-dispatch.test.ts", specifiers: ["@stwd/db"] },
      {
        file: "packages/proxy/src/__tests__/zz-proxy-spend-limit.test.ts",
        specifiers: ["@stwd/db"],
      },
      {
        file: "packages/webhooks/src/__tests__/persistent-queue.test.ts",
        specifiers: ["@stwd/db"],
      },
    ]);
  });
});
