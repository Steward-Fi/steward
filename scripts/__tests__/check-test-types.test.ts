import { afterEach, describe, expect, it } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
  BASELINE_PATH,
  type Counts,
  compare,
  parseTscOutput,
  run,
  serializeBaseline,
  type TscRunner,
} from "../check-test-types";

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
    write(root, `packages/${pkg}/tsconfig.json`, "{}");
    write(root, `packages/${pkg}/tsconfig.test.json`, "{}");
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

async function exec(root: string, runner: TscRunner, update = false) {
  const lines: string[] = [];
  const code = await run({ root, runner, update, log: (line) => lines.push(line) });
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
    write(root, "packages/gamma/tsconfig.json", "{}");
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
