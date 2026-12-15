import { afterEach, describe, expect, it } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { auditDafnySpec, checkPrRange, suggestRemap } from "../check-formal-vacuity";

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: "drift-test",
  GIT_AUTHOR_EMAIL: "drift-test@example.invalid",
  GIT_COMMITTER_NAME: "drift-test",
  GIT_COMMITTER_EMAIL: "drift-test@example.invalid",
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_CONFIG_GLOBAL: "/dev/null",
};

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function repo(): {
  root: string;
  git: (...args: string[]) => string;
  commit: (files: Record<string, string>, msg: string) => string;
} {
  const root = mkdtempSync(join(tmpdir(), "formal-drift-pr-"));
  dirs.push(root);
  const git = (...args: string[]): string => {
    const res = Bun.spawnSync(["git", ...args], {
      cwd: root,
      env: GIT_ENV,
      stdout: "pipe",
      stderr: "pipe",
    });
    if (res.exitCode !== 0) throw new Error(`git ${args.join(" ")}: ${res.stderr.toString()}`);
    return res.stdout.toString().trim();
  };
  git("init", "-q", "-b", "main");
  const commit = (files: Record<string, string>, msg: string): string => {
    for (const [path, content] of Object.entries(files)) {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      writeFileSync(join(root, path), content);
    }
    git("add", "-A");
    git("commit", "-q", "-m", msg);
    return git("rev-parse", "HEAD");
  };
  return { root, git, commit };
}

const spec = (covered: string[], sha: string) =>
  `// covered_files: ${covered.join(", ")}\n// last_checked_sha: ${sha}\nmodule m {\n  val inv = true\n}\n`;

const QA = "packages/invariants/quint/alpha.qnt";
const QB = "packages/invariants/quint/beta.qnt";
const DF = "packages/invariants/dafny/gamma.dfy";

function seeded() {
  const r = repo();
  const base = r.commit(
    {
      "src/a.ts": "a1\n",
      "src/b.ts": "b1\n",
      "README.md": "x\n",
      [QA]: spec(["src/a.ts"], "0000000"),
      [QB]: spec(["src/a.ts", "src/b.ts"], "0000000"),
      [DF]: spec(["src/b.ts"], "0000000"),
    },
    "base",
  );
  return { ...r, base };
}

const msg = (name: string, file: string) =>
  `${name} covers ${file} (changed in this PR) but its header was not updated; re-verify the model against the diff and bump last_checked_sha, or remodel`;

describe("check-formal-vacuity --pr-range", () => {
  it("fails when a covered file changes without its spec, naming the spec", () => {
    const r = seeded();
    const head = r.commit({ "src/b.ts": "b2\n" }, "change b");
    const res = checkPrRange(r.root, `${r.base}..${head}`);
    expect(res.exitCode).toBe(1);
    expect(res.err).toContain(msg("beta.qnt", "src/b.ts"));
    expect(res.err).toContain(msg("gamma.dfy", "src/b.ts"));
    expect(res.err.join("\n")).not.toContain("alpha.qnt");
  });

  it("names every spec covering the same changed file", () => {
    const r = seeded();
    const head = r.commit({ "src/a.ts": "a2\n" }, "change a");
    const res = checkPrRange(r.root, `${r.base}..${head}`);
    expect(res.exitCode).toBe(1);
    expect(res.err.slice(0, 2)).toEqual([
      msg("alpha.qnt", "src/a.ts"),
      msg("beta.qnt", "src/a.ts"),
    ]);
  });

  it("passes when the same change bumps the spec header in the range", () => {
    const r = seeded();
    r.commit({ "src/b.ts": "b2\n" }, "change b");
    const head = r.commit(
      { [QB]: spec(["src/a.ts", "src/b.ts"], "1111111"), [DF]: spec(["src/b.ts"], "1111111") },
      "re-verify",
    );
    const res = checkPrRange(r.root, `${r.base}..${head}`);
    expect(res.err).toEqual([]);
    expect(res.exitCode).toBe(0);
  });

  it("passes when only non-covered files change", () => {
    const r = seeded();
    const head = r.commit({ "README.md": "y\n", "src/c.ts": "c\n" }, "docs");
    expect(checkPrRange(r.root, `${r.base}..${head}`).exitCode).toBe(0);
  });

  it("passes when a spec changes with no covered file changed", () => {
    const r = seeded();
    const head = r.commit({ [QA]: `${spec(["src/a.ts"], "0000000")}// note\n` }, "spec only");
    expect(checkPrRange(r.root, `${r.base}..${head}`).exitCode).toBe(0);
  });

  it("counts a rename of a covered file as a change", () => {
    const r = seeded();
    r.git("mv", "src/a.ts", "src/a2.ts");
    r.git("commit", "-q", "-m", "rename");
    const res = checkPrRange(r.root, `${r.base}..HEAD`);
    expect(res.exitCode).toBe(1);
    expect(res.err).toContain(msg("alpha.qnt", "src/a.ts"));
  });

  it("diffs from the merge base, so base-branch drift is not attributed to the PR", () => {
    const r = seeded();
    r.git("checkout", "-q", "-b", "feature");
    const head = r.commit({ "README.md": "pr\n" }, "pr");
    r.git("checkout", "-q", "main");
    const advanced = r.commit({ "src/a.ts": "a-main\n" }, "main drift");
    expect(checkPrRange(r.root, `${advanced}..${head}`).exitCode).toBe(0);
  });

  it("fails closed on an unresolvable base, head, or malformed range", () => {
    const r = seeded();
    for (const range of [
      `deadbeefdeadbeefdeadbeefdeadbeefdeadbeef..${r.base}`,
      `..${r.base}`,
      `${r.base}..nope`,
      `--output=x..${r.base}`,
      `${r.base}...${r.base}`,
      r.base,
    ]) {
      const res = checkPrRange(r.root, range);
      expect(res.exitCode).toBe(2);
      expect(res.err.join("\n")).toContain("refusing to pass");
    }
  });
});

describe("check-formal-vacuity --suggest-remap", () => {
  it("reports the last first-parent commit that changed a covered file, without editing", async () => {
    const r = seeded();
    const last = r.commit({ "src/b.ts": "b2\n" }, "last covered change");
    r.commit({ "README.md": "later\n" }, "unrelated");
    const before = await Bun.file(join(r.root, DF)).text();
    const res = suggestRemap(r.root, "gamma.dfy");
    expect(res.exitCode).toBe(0);
    expect(res.out.join("\n")).toContain("0000000 is not a commit in this repository");
    expect(res.out.join("\n")).toContain(`candidate ${last}`);
    expect(res.out.join("\n")).toContain("report only, nothing was edited");
    expect(await Bun.file(join(r.root, DF)).text()).toBe(before);
  });

  it("refuses a shallow clone instead of naming the boundary commit; full history is the control", () => {
    const r = seeded();
    const last = r.commit({ "src/b.ts": "b2\n" }, "last covered change");
    r.commit({ "README.md": "tip\n" }, "unrelated tip");
    const full = suggestRemap(r.root, "gamma");
    expect(full.exitCode).toBe(0);
    expect(full.out.join("\n")).toContain(`candidate ${last}`);

    const clone = mkdtempSync(join(tmpdir(), "formal-drift-shallow-"));
    dirs.push(clone);
    for (const depth of ["1", "2"]) {
      rmSync(clone, { recursive: true, force: true });
      r.git("clone", "-q", "--depth", depth, `file://${r.root}`, clone);
      const res = suggestRemap(clone, "gamma");
      expect(res.exitCode).toBe(2);
      expect(res.out).toEqual([]);
      expect(res.err.join("\n")).toContain(
        "history too shallow to suggest a remap; fetch full history",
      );
      const pr = checkPrRange(clone, "HEAD~0..HEAD");
      expect(pr.exitCode).toBe(2);
      expect(pr.err.join("\n")).toContain("shallow");
    }
  });

  it("refuses a parentless candidate even without a shallow marker", () => {
    const r = repo();
    r.commit({ "src/a.ts": "a\n", [QA]: spec(["src/a.ts"], "0000000") }, "root");
    r.commit({ "README.md": "x\n" }, "tip");
    const res = suggestRemap(r.root, "alpha");
    expect(res.exitCode).toBe(2);
    expect(res.err.join("\n")).toContain("history too shallow");
  });

  it("treats covered paths literally, not as pathspec magic", () => {
    const r = repo();
    const base = r.commit(
      {
        "src/[id].ts": "covered\n",
        "src/i.ts": "sibling\n",
        "src/x*.ts": "star\n",
        "src/xy.ts": "sibling\n",
        [QA]: spec(["src/[id].ts", "src/x*.ts"], "0000000"),
      },
      "base",
    );
    const touched = r.commit({ "src/[id].ts": "covered2\n" }, "covered change");
    const siblings = r.commit({ "src/i.ts": "s2\n", "src/xy.ts": "s2\n" }, "siblings only");
    expect(checkPrRange(r.root, `${touched}..${siblings}`).exitCode).toBe(0);
    const res = checkPrRange(r.root, `${base}..${touched}`);
    expect(res.err).toContain(msg("alpha.qnt", "src/[id].ts"));
    expect(res.err.join("\n")).not.toContain("src/x*.ts");
    const remap = suggestRemap(r.root, "alpha");
    expect(remap.exitCode).toBe(0);
    expect(remap.out.join("\n")).toContain(`candidate ${touched}`);
  });

  it("refuses an unknown spec", () => {
    const r = seeded();
    expect(suggestRemap(r.root, "missing.qnt").exitCode).toBe(2);
  });
});

it("reports committed drift against a Dafny header in the full audit", () => {
  const r = seeded();
  const proof = `// covered_files: src/b.ts\n// last_checked_sha: ${r.base}\nlemma Plus(x:int) ensures x+1 > x {}`;
  r.commit({ [DF]: proof }, "pin proof");
  expect(auditDafnySpec(DF, proof, r.root)).toEqual([]);
  r.commit({ "src/b.ts": "new behavior" }, "change b");
  expect(auditDafnySpec(DF, proof, r.root).map((f) => f.rule)).toEqual(["spec-drift"]);
});
