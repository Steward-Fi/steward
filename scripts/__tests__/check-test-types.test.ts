import { afterEach, describe, expect, it } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import {
  BASELINE_PATH,
  type Counts,
  compare,
  defaultTscRunner,
  parseArgs,
  parseTscOutput,
  run,
  serializeBaseline,
  type TscRunner,
  validateTestConfig,
} from "../check-test-types";

const REPO_TSC = resolve(import.meta.dir, "../../node_modules/.bin/tsc");
const BASE_TSCONFIG = JSON.stringify({
  compilerOptions: { strict: true, noEmit: true, skipLibCheck: false, types: [] },
  include: ["src"],
  exclude: ["src/__tests__"],
});
const CANONICAL_TEST_TSCONFIG = {
  extends: "./tsconfig.json",
  compilerOptions: { noEmit: true, rootDir: "../.." },
  include: ["src"],
  exclude: ["dist", "node_modules"],
};

const roots: string[] = [];

function write(root: string, path: string, content: string) {
  const full = join(root, path);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, content);
}

/** A two-package workspace whose tsc output is scripted per package. */
function fixture(baseline?: Counts) {
  const root = mkdtempSync(join(tmpdir(), "test-types-"));
  roots.push(root);
  for (const pkg of ["alpha", "beta"]) {
    write(root, `packages/${pkg}/package.json`, "{}");
    write(root, `packages/${pkg}/tsconfig.json`, BASE_TSCONFIG);
    write(root, `packages/${pkg}/tsconfig.test.json`, JSON.stringify(CANONICAL_TEST_TSCONFIG));
    write(root, `packages/${pkg}/src/__tests__/a.test.ts`, "");
  }
  if (baseline) write(root, BASELINE_PATH, serializeBaseline(baseline));
  return root;
}

function scripted(outputs: Record<string, string[]>): TscRunner {
  return async (pkg) => {
    const lines = outputs[pkg] ?? [];
    return { code: lines.length ? 2 : 0, output: lines.join("\n"), durationMs: 1 };
  };
}

const err = (file: string, n = 1) =>
  Array.from({ length: n }, (_, i) => `${file}(${i + 1},1): error TS2322: Type mismatch.`);

async function exec(root: string, runner: TscRunner, update = false, base?: string) {
  const lines: string[] = [];
  const code = await run({ root, runner, update, base, log: (line) => lines.push(line) });
  return { code, out: lines.join("\n") };
}

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("check-test-types ratchet", () => {
  const baseline: Counts = {
    "packages/alpha": { "packages/alpha/src/__tests__/a.test.ts": 2 },
    "packages/beta": {},
  };

  it("passes when counts match the baseline", async () => {
    const root = fixture(baseline);
    const { code, out } = await exec(
      root,
      scripted({ "packages/alpha": err("src/__tests__/a.test.ts", 2) }),
    );
    expect(code).toBe(0);
    expect(out).toContain("OK: 2 package(s), 2 baselined");
  });

  it("fails when a file's count goes up", async () => {
    const root = fixture(baseline);
    const { code, out } = await exec(
      root,
      scripted({ "packages/alpha": err("src/__tests__/a.test.ts", 3) }),
    );
    expect(code).toBe(1);
    expect(out).toContain("packages/alpha: packages/alpha/src/__tests__/a.test.ts 2 -> 3");
  });

  it("fails when a package at zero regresses", async () => {
    const root = fixture(baseline);
    const { code, out } = await exec(
      root,
      scripted({
        "packages/alpha": err("src/__tests__/a.test.ts", 2),
        "packages/beta": err("src/__tests__/a.test.ts"),
      }),
    );
    expect(code).toBe(1);
    expect(out).toContain("packages/beta: packages/beta/src/__tests__/a.test.ts 0 -> 1");
  });

  it("fails when errors move to a new file even if the package total is unchanged", async () => {
    const root = fixture(baseline);
    const { code, out } = await exec(
      root,
      scripted({
        "packages/alpha": [...err("src/__tests__/a.test.ts"), ...err("src/__tests__/new.test.ts")],
      }),
    );
    expect(code).toBe(1);
    expect(out).toContain("packages/alpha/src/__tests__/new.test.ts 0 -> 1");
    expect(out).toContain(
      "improved: packages/alpha: packages/alpha/src/__tests__/a.test.ts 2 -> 1",
    );
  });

  it("passes with a reminder when a count goes down", async () => {
    const root = fixture(baseline);
    const { code, out } = await exec(
      root,
      scripted({ "packages/alpha": err("src/__tests__/a.test.ts") }),
    );
    expect(code).toBe(0);
    expect(out).toContain(
      "improved: packages/alpha: packages/alpha/src/__tests__/a.test.ts 2 -> 1",
    );
    expect(out).toContain("bun scripts/check-test-types.ts --update");
  });

  it("--update rewrites the baseline from current results and drops zero entries", async () => {
    const root = fixture(baseline);
    const { code } = await exec(
      root,
      scripted({ "packages/beta": err("src/__tests__/a.test.ts", 4) }),
      true,
    );
    expect(code).toBe(0);
    const written = JSON.parse(readFileSync(join(root, BASELINE_PATH), "utf8"));
    expect(written.packages).toEqual({
      "packages/alpha": {},
      "packages/beta": { "packages/beta/src/__tests__/a.test.ts": 4 },
    });
    expect(
      (await exec(root, scripted({ "packages/beta": err("src/__tests__/a.test.ts", 4) }))).code,
    ).toBe(0);
  });

  it("fails when a package with test files has no tsconfig.test.json", async () => {
    const root = fixture(baseline);
    write(root, "packages/gamma/package.json", "{}");
    write(root, "packages/gamma/tsconfig.json", BASE_TSCONFIG);
    write(root, "packages/gamma/src/x.test.ts", "");
    const { code, out } = await exec(
      root,
      scripted({ "packages/alpha": err("src/__tests__/a.test.ts", 2) }),
    );
    expect(code).toBe(1);
    expect(out).toContain("packages/gamma: has test files but no tsconfig.test.json");
  });

  it("fails when tsc exits non-zero without a parseable diagnostic", async () => {
    const root = fixture(baseline);
    const runner: TscRunner = async (pkg) =>
      pkg === "packages/beta"
        ? { code: 1, output: "tsc crashed", durationMs: 1 }
        : { code: 2, output: err("src/__tests__/a.test.ts", 2).join("\n"), durationMs: 1 };
    const { code, out } = await exec(root, runner);
    expect(code).toBe(1);
    expect(out).toContain("packages/beta: tsc exited 1 without a parseable diagnostic");
  });
});

describe("parseTscOutput", () => {
  it("keys diagnostics by repo-relative file, including cross-package paths", () => {
    const output = [
      "src/__tests__/a.test.ts(1,2): error TS2322: x",
      "  continuation line that is not a diagnostic",
      "../other/src/b.ts(3,4): error TS2339: y",
      "error TS5023: Unknown compiler option",
    ].join("\n");
    expect(parseTscOutput(output, "/repo", "packages/alpha")).toEqual({
      "packages/alpha/src/__tests__/a.test.ts": 1,
      "packages/other/src/b.ts": 1,
      "packages/alpha/tsconfig.test.json": 1,
    });
  });

  it("compare treats files missing from the baseline as zero", () => {
    expect(compare({}, { p: { f: 1 } }).increases).toEqual(["p: f 0 -> 1"]);
    expect(compare({ p: { f: 1 } }, {}).decreases).toEqual(["p: f 1 -> 0"]);
  });
});

describe("tsconfig.test.json validation", () => {
  const weaken = (root: string, patch: Record<string, unknown>) =>
    write(
      root,
      "packages/alpha/tsconfig.test.json",
      JSON.stringify({ ...CANONICAL_TEST_TSCONFIG, ...patch }),
    );
  const options = (extra: Record<string, unknown>) => ({
    compilerOptions: { ...CANONICAL_TEST_TSCONFIG.compilerOptions, ...extra },
  });

  it("accepts the canonical config", () => {
    expect(validateTestConfig(fixture(), "packages/alpha")).toEqual([]);
  });

  it.each([
    ["strict:false", options({ strict: false }), 'disallowed compilerOptions key "strict"'],
    [
      "noImplicitAny:false",
      options({ noImplicitAny: false }),
      "noImplicitAny is weaker than the package tsconfig.json",
    ],
    ["noCheck", options({ noCheck: true }), "noCheck is not allowed"],
    [
      "skipLibCheck:true against a false base",
      options({ skipLibCheck: true }),
      "skipLibCheck is weaker than the package tsconfig.json",
    ],
    ["noEmit:false", options({ noEmit: false }), "noEmit must be true"],
    [
      "a single-file exclude",
      { exclude: ["dist", "src/__tests__/a.test.ts"] },
      "does not include packages/alpha/src/__tests__/a.test.ts",
    ],
    ["a narrowed include", { include: ["src/index.ts"] }, 'include must be exactly ["src"]'],
    ["a foreign extends", { extends: "../../tsconfig.json" }, 'must extend "./tsconfig.json"'],
    ["a files list", { files: [] }, 'disallowed top-level key "files"'],
  ])("rejects %s", async (_label, patch, message) => {
    const root = fixture();
    weaken(root, patch);
    expect(validateTestConfig(root, "packages/alpha")).toContain(message);
    const runs: string[] = [];
    const { code, out } = await exec(root, async (pkg) => {
      runs.push(pkg);
      return { code: 0, output: "", durationMs: 1 };
    });
    expect(code).toBe(1);
    expect(out).toContain(`FAIL packages/alpha/tsconfig.test.json: ${message}`);
    expect(runs).toEqual(["packages/beta"]);
  });

  it("accepts an option the package base itself already relaxes", () => {
    const root = fixture();
    write(
      root,
      "packages/alpha/tsconfig.json",
      JSON.stringify({ compilerOptions: { strict: true, noImplicitAny: false, noEmit: true } }),
    );
    expect(validateTestConfig(root, "packages/alpha")).toEqual([]);
  });

  it("fails a package with test files and no tsconfig at all", async () => {
    const root = fixture();
    write(root, "packages/seed/package.json", "{}");
    write(root, "packages/seed/src/__tests__/x.test.ts", "");
    const { code, out } = await exec(root, scripted({}));
    expect(code).toBe(1);
    expect(out).toContain("FAIL packages/seed: has test files but no tsconfig.test.json");
  });

  it("reports a test config without a base tsconfig", () => {
    const root = fixture();
    write(root, "packages/seed/package.json", "{}");
    write(root, "packages/seed/tsconfig.test.json", JSON.stringify(CANONICAL_TEST_TSCONFIG));
    write(root, "packages/seed/src/x.test.ts", "");
    expect(validateTestConfig(root, "packages/seed")).toEqual([
      "no tsconfig.json for tsconfig.test.json to extend",
    ]);
  });
});

describe("real tsc", () => {
  it("counts an implicit-any error in a test file and fails it against a zero budget", async () => {
    const root = fixture();
    write(root, "packages/alpha/src/__tests__/a.test.ts", "export const f = (x) => x;\n");
    const { code, out } = await exec(root, defaultTscRunner(root, REPO_TSC));
    expect(code).toBe(1);
    expect(out).toContain("packages/alpha/src/__tests__/a.test.ts 0 -> 1");
  });
});

describe("abnormal tsc exits", () => {
  const baseline: Counts = {
    "packages/alpha": { "packages/alpha/src/__tests__/a.test.ts": 1 },
    "packages/beta": {},
  };
  const crashAfterKnown =
    (result: { code: number | null; signal?: NodeJS.Signals | null }): TscRunner =>
    async (pkg) =>
      pkg === "packages/alpha"
        ? { ...result, output: err("src/__tests__/a.test.ts").join("\n"), durationMs: 1 }
        : { code: 0, output: "", durationMs: 1 };

  it("fails exit 137 after a known diagnostic", async () => {
    const root = fixture(baseline);
    const { code, out } = await exec(root, crashAfterKnown({ code: 137 }));
    expect(code).toBe(1);
    expect(out).toContain("FAIL packages/alpha: tsc exited 137; its diagnostics may be incomplete");
  });

  it("fails a signal kill after a known diagnostic", async () => {
    const root = fixture(baseline);
    const { code, out } = await exec(root, crashAfterKnown({ code: null, signal: "SIGKILL" }));
    expect(code).toBe(1);
    expect(out).toContain("tsc was killed by SIGKILL");
  });

  it("fails tsc's InvalidProject status (3) even with diagnostics", async () => {
    const root = fixture(baseline);
    expect((await exec(root, crashAfterKnown({ code: 3 }))).code).toBe(1);
  });

  it("--update refuses to write after an incomplete run", async () => {
    const root = fixture(baseline);
    const before = readFileSync(join(root, BASELINE_PATH), "utf8");
    const { code, out } = await exec(root, crashAfterKnown({ code: 137 }), true);
    expect(code).toBe(1);
    expect(out).toContain("not updating");
    expect(readFileSync(join(root, BASELINE_PATH), "utf8")).toBe(before);
  });
});

describe("--base budget comparison", () => {
  const git = (root: string, ...args: string[]) => {
    const result = spawnSync("git", args, { cwd: root, encoding: "utf8" });
    if (result.status !== 0) throw new Error(result.stderr);
    return result.stdout.trim();
  };
  function repo(baseBaseline?: Counts) {
    const root = fixture(baseBaseline);
    git(root, "init", "-q");
    git(root, "add", "-A");
    git(
      root,
      "-c",
      "user.name=t",
      "-c",
      "user.email=t@example.invalid",
      "commit",
      "-qm",
      "base",
      "--no-gpg-sign",
    );
    return { root, base: git(root, "rev-parse", "HEAD") };
  }
  const alphaErrors = (n: number) =>
    scripted({ "packages/alpha": err("src/__tests__/a.test.ts", n) });

  it("rejects a raised file budget even when the tree matches the new baseline", async () => {
    const { root, base } = repo({
      "packages/alpha": { "packages/alpha/src/__tests__/a.test.ts": 1 },
    });
    write(
      root,
      BASELINE_PATH,
      serializeBaseline({ "packages/alpha": { "packages/alpha/src/__tests__/a.test.ts": 2 } }),
    );
    const { code, out } = await exec(root, alphaErrors(2), false, base);
    expect(code).toBe(1);
    expect(out).toContain(
      `FAIL baseline budget raised versus ${base}: packages/alpha: packages/alpha/src/__tests__/a.test.ts 1 -> 2`,
    );
  });

  it("rejects a new file with a positive budget", async () => {
    const { root, base } = repo({ "packages/alpha": {} });
    write(
      root,
      BASELINE_PATH,
      serializeBaseline({ "packages/alpha": { "packages/alpha/src/__tests__/new.test.ts": 1 } }),
    );
    const { code, out } = await exec(
      root,
      scripted({ "packages/alpha": err("src/__tests__/new.test.ts") }),
      false,
      base,
    );
    expect(code).toBe(1);
    expect(out).toContain("packages/alpha/src/__tests__/new.test.ts 0 -> 1");
  });

  it("accepts a lowered budget", async () => {
    const { root, base } = repo({
      "packages/alpha": { "packages/alpha/src/__tests__/a.test.ts": 2 },
    });
    write(
      root,
      BASELINE_PATH,
      serializeBaseline({ "packages/alpha": { "packages/alpha/src/__tests__/a.test.ts": 1 } }),
    );
    expect((await exec(root, alphaErrors(1), false, base)).code).toBe(0);
  });

  it("bootstraps when the base has no baseline", async () => {
    const { root, base } = repo();
    write(
      root,
      BASELINE_PATH,
      serializeBaseline({ "packages/alpha": { "packages/alpha/src/__tests__/a.test.ts": 2 } }),
    );
    const { code, out } = await exec(root, alphaErrors(2), false, base);
    expect(code).toBe(0);
    expect(out).toContain("accepting the committed baseline as the bootstrap");
  });

  it("throws on an unresolvable or option-like base", async () => {
    const { root } = repo();
    await expect(exec(root, alphaErrors(0), false, "no-such-ref")).rejects.toThrow(
      "does not resolve to a commit",
    );
    await expect(exec(root, alphaErrors(0), false, "--output=x")).rejects.toThrow(
      "not a plain git revision",
    );
  });

  it("parses --base and rejects combining it with --update", () => {
    expect(parseArgs(["--base", "abc"])).toEqual({ update: false, base: "abc" });
    expect(parseArgs(["--base=abc"])).toEqual({ update: false, base: "abc" });
    expect(() => parseArgs(["--update", "--base", "abc"])).toThrow("cannot be combined");
    expect(() => parseArgs(["--bse", "abc"])).toThrow("unknown argument");
  });
});

describe("path normalization", () => {
  it("normalizes backslash separators in tsc output", () => {
    expect(
      parseTscOutput(
        "src\\__tests__\\a.test.ts(1,1): error TS2322: x\r\n",
        "/repo",
        "packages/alpha",
      ),
    ).toEqual({ "packages/alpha/src/__tests__/a.test.ts": 1 });
  });
});

function gitIn(root: string, ...args: string[]) {
  const result = spawnSync("git", args, { cwd: root, encoding: "utf8" });
  if (result.status !== 0) throw new Error(result.stderr);
  return result.stdout.trim();
}

function commitAll(root: string, message: string) {
  if (!existsSync(join(root, ".git"))) gitIn(root, "init", "-q");
  gitIn(root, "add", "-A");
  gitIn(
    root,
    "-c",
    "user.name=t",
    "-c",
    "user.email=t@example.invalid",
    "commit",
    "-qm",
    message,
    "--no-gpg-sign",
  );
  return gitIn(root, "rev-parse", "HEAD");
}

describe("types validation", () => {
  const NODE_TYPES = resolve(import.meta.dir, "../../node_modules/@types");
  function nodeFixture(testTypes: unknown) {
    const root = fixture({ "packages/alpha": {}, "packages/beta": {} });
    write(
      root,
      "packages/alpha/tsconfig.json",
      JSON.stringify({
        compilerOptions: {
          strict: true,
          noEmit: true,
          skipLibCheck: true,
          types: ["node"],
          typeRoots: [NODE_TYPES],
        },
        include: ["src"],
        exclude: ["src/__tests__"],
      }),
    );
    const compilerOptions: Record<string, unknown> = { noEmit: true, rootDir: "../.." };
    if (testTypes !== undefined) compilerOptions.types = testTypes;
    write(
      root,
      "packages/alpha/tsconfig.test.json",
      JSON.stringify({ ...CANONICAL_TEST_TSCONFIG, compilerOptions }),
    );
    write(
      root,
      "packages/alpha/src/__tests__/a.test.ts",
      "export const t: number = setTimeout(() => {}, 10);\n",
    );
    return root;
  }

  it("inherited node types surface the real setTimeout error", async () => {
    const root = nodeFixture(undefined);
    expect(validateTestConfig(root, "packages/alpha")).toEqual([]);
    const { code, out } = await exec(root, defaultTscRunner(root, REPO_TSC));
    expect(code).toBe(1);
    expect(out).toContain("packages/alpha/src/__tests__/a.test.ts 0 -> 1");
  });

  it("rejects types: [] that would drop node globals and hide that error", async () => {
    const root = nodeFixture([]);
    expect(validateTestConfig(root, "packages/alpha")).toContain(
      'types must be omitted or exactly ["node","bun"]',
    );
    const { code, out } = await exec(root, defaultTscRunner(root, REPO_TSC));
    expect(code).toBe(1);
    expect(out).toContain("FAIL packages/alpha/tsconfig.test.json: types must be omitted");
  });

  it.each([
    [["bun"]],
    [["bun", "node"]],
    [["node", "bun", "dom"]],
  ])("rejects types %j against a node base", (types) => {
    expect(validateTestConfig(nodeFixture(types), "packages/alpha")).toContain(
      'types must be omitted or exactly ["node","bun"]',
    );
  });

  it("accepts the base list plus bun", () => {
    expect(validateTestConfig(nodeFixture(["node", "bun"]), "packages/alpha")).toEqual([]);
  });

  it("requires inheritance when the base sets no types", () => {
    const root = fixture();
    write(
      root,
      "packages/alpha/tsconfig.json",
      JSON.stringify({ compilerOptions: { strict: true, noEmit: true }, include: ["src"] }),
    );
    write(
      root,
      "packages/alpha/tsconfig.test.json",
      JSON.stringify({
        ...CANONICAL_TEST_TSCONFIG,
        compilerOptions: { noEmit: true, rootDir: "../..", types: ["bun"] },
      }),
    );
    expect(validateTestConfig(root, "packages/alpha")).toContain(
      "types must be inherited from the package tsconfig.json (omit it)",
    );
  });
});

describe("--base compiler option floor", () => {
  const ROOT_TSCONFIG = JSON.stringify({ compilerOptions: { strict: true, noEmit: true } });
  const PKG_TSCONFIG = JSON.stringify({
    extends: "../../tsconfig.json",
    compilerOptions: { types: [] },
    include: ["src"],
    exclude: ["src/__tests__"],
  });
  function repoWithRoot() {
    const root = fixture({ "packages/alpha": {}, "packages/beta": {} });
    write(root, "tsconfig.json", ROOT_TSCONFIG);
    for (const pkg of ["alpha", "beta"]) write(root, `packages/${pkg}/tsconfig.json`, PKG_TSCONFIG);
    write(root, "packages/alpha/src/__tests__/a.test.ts", "export const f = (x) => x;\n");
    return { root, base: commitAll(root, "base") };
  }
  const setPkgOptions = (root: string, extra: Record<string, unknown>) =>
    write(
      root,
      "packages/alpha/tsconfig.json",
      JSON.stringify({ ...JSON.parse(PKG_TSCONFIG), compilerOptions: { types: [], ...extra } }),
    );

  it("fails on the implicit-any error with unchanged configs", async () => {
    const { root, base } = repoWithRoot();
    const { code, out } = await exec(root, defaultTscRunner(root, REPO_TSC), false, base);
    expect(code).toBe(1);
    expect(out).toContain("packages/alpha/src/__tests__/a.test.ts 0 -> 1");
  });

  it.each([
    ["strict:false in the package base", { strict: false }, "noImplicitAny"],
    ["noImplicitAny:false in the package base", { noImplicitAny: false }, "noImplicitAny"],
    ["noCheck in the package base", { noCheck: true }, "noCheck"],
  ])("rejects %s even though the error disappears", async (_label, extra, option) => {
    const { root, base } = repoWithRoot();
    setPkgOptions(root, extra);
    const { code, out } = await exec(root, defaultTscRunner(root, REPO_TSC), false, base);
    expect(code).toBe(1);
    expect(out).toContain(`FAIL packages/alpha/tsconfig.json weakens ${option} versus ${base}`);
  });

  it("rejects a root tsconfig weakening inherited through extends", async () => {
    const { root, base } = repoWithRoot();
    write(root, "tsconfig.json", JSON.stringify({ compilerOptions: { noEmit: true } }));
    const { code, out } = await exec(root, defaultTscRunner(root, REPO_TSC), false, base);
    expect(code).toBe(1);
    expect(out).toContain(`FAIL packages/alpha/tsconfig.json weakens noImplicitAny versus ${base}`);
    expect(out).toContain(
      `FAIL packages/beta/tsconfig.json weakens strictNullChecks versus ${base}`,
    );
  });

  it("allows tightening and exempts packages that are new since the base", async () => {
    const { root, base } = repoWithRoot();
    setPkgOptions(root, { noUncheckedIndexedAccess: true });
    write(root, "packages/alpha/src/__tests__/a.test.ts", "export const f = (x: number) => x;\n");
    write(root, "packages/gamma/package.json", "{}");
    write(
      root,
      "packages/gamma/tsconfig.json",
      JSON.stringify({ compilerOptions: { noEmit: true } }),
    );
    write(root, "packages/gamma/tsconfig.test.json", JSON.stringify(CANONICAL_TEST_TSCONFIG));
    write(root, "packages/gamma/src/__tests__/g.test.ts", "export const g = 1;\n");
    const { code, out } = await exec(root, defaultTscRunner(root, REPO_TSC), false, base);
    expect(out).not.toContain("weakens");
    expect(code).toBe(0);
  });
});

describe("test file extensions", () => {
  it.each([
    "x.test.mts",
    "x.spec.cts",
    "x.test.tsx",
    "x.spec.ts",
  ])("discovers %s and fails a package without a test config", async (name) => {
    const root = fixture();
    write(root, "packages/gamma/package.json", "{}");
    write(root, `packages/gamma/src/${name}`, "");
    const { code, out } = await exec(root, scripted({}));
    expect(code).toBe(1);
    expect(out).toContain("FAIL packages/gamma: has test files but no tsconfig.test.json");
  });

  it("requires .mts/.cts test files to be covered by the test config", () => {
    const root = fixture();
    write(root, "packages/alpha/src/__tests__/b.test.mts", "");
    write(root, "packages/alpha/src/__tests__/c.spec.cts", "");
    expect(validateTestConfig(root, "packages/alpha")).toEqual([]);
    write(
      root,
      "packages/alpha/tsconfig.test.json",
      JSON.stringify({ ...CANONICAL_TEST_TSCONFIG, exclude: ["dist", "src/**/*.mts"] }),
    );
    expect(validateTestConfig(root, "packages/alpha")).toContain(
      "does not include packages/alpha/src/__tests__/b.test.mts",
    );
  });
});

describe("empty --base values", () => {
  it.each([
    [["--base="]],
    [["--update", "--base="]],
    [["--base"]],
    [["--base", ""]],
  ])("rejects %j", (argv) => {
    expect(() => parseArgs(argv)).toThrow("--base requires a git revision");
  });
});
