/**
 * `bun scripts/check-formal-vacuity.ts`
 *
 * Static anti-vacuity and spec-drift audit for formal specifications under
 * `packages/invariants/` (Quint `.qnt`, and Dafny `.dfy` if present).
 *
 * A spec fails when it could pass trivially or has silently drifted:
 * - missing `// covered_files:` header, or a covered path that does not exist
 * - missing / invalid `// last_checked_sha:` (must resolve to a git commit)
 * - drift: a covered file changed after `last_checked_sha` in a commit that did
 *   not also touch the spec
 * - proof bypasses (`assume`, `{:verify false}`, `{:axiom}`) or tautologies
 *   (`val inv = true`, `.expect(true)`, `ensures true`)
 * - no `val inv` state invariant
 * - no reachability witness (`run *ReachableTest`) or no adversarial witness
 *   (`run *RejectTest`), or a witness without any `.expect(...)` assertion
 * - the invariants manifest stops checking `--invariant=inv` / `quint test`
 */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";

export interface VacuityFinding {
  readonly file: string;
  readonly line: number;
  readonly rule: string;
  readonly detail: string;
}

export interface DriftHeader {
  readonly coveredFiles: readonly string[];
  readonly lastCheckedSha: string | null;
  readonly rawSha: string | null;
}

const COVERED_FILES_RE = /^\s*\/\/\s*covered_files:\s*(.+)$/;
const LAST_CHECKED_SHA_RE = /^\s*\/\/\s*last_checked_sha:\s*(\S+)\s*$/;
const SHA_SHAPE_RE = /^[0-9a-f]{7,40}$/;
const HEADER_LINES = 20;

function normalizePath(p: string): string {
  return p.split(sep).join("/");
}

function stripLineComment(line: string): string {
  const idx = line.indexOf("//");
  return idx >= 0 ? line.slice(0, idx) : line;
}

/** Parses `// covered_files:` and `// last_checked_sha:` headers from the top of a spec. */
export function parseDriftHeader(content: string): DriftHeader {
  let coveredFiles: string[] = [];
  let lastCheckedSha: string | null = null;
  let rawSha: string | null = null;
  for (const line of content.split(/\r?\n/).slice(0, HEADER_LINES)) {
    const cf = COVERED_FILES_RE.exec(line);
    if (cf?.[1]) {
      coveredFiles = cf[1]
        .split(",")
        .map((s) => s.trim())
        .filter((s) => s.length > 0);
    }
    const sha = LAST_CHECKED_SHA_RE.exec(line);
    if (sha?.[1]) {
      rawSha = sha[1];
      lastCheckedSha = SHA_SHAPE_RE.test(sha[1]) ? sha[1] : null;
    }
  }
  return { coveredFiles, lastCheckedSha, rawSha };
}

function git(root: string, args: readonly string[]): { ok: boolean; out: string } {
  const res = Bun.spawnSync(["git", ...args], { cwd: root, stdout: "pipe", stderr: "pipe" });
  return { ok: res.exitCode === 0, out: new TextDecoder().decode(res.stdout) };
}

function lines(out: string): string[] {
  return out
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

/** Validates drift headers: presence, covered paths on disk, commit validity, and drift. */
export function auditSpecDriftHeader(
  relativePath: string,
  content: string,
  root?: string,
): VacuityFinding[] {
  const file = normalizePath(relativePath);
  const findings: VacuityFinding[] = [];
  const header = parseDriftHeader(content);
  const push = (rule: string, detail: string) => findings.push({ file, line: 1, rule, detail });

  if (header.coveredFiles.length === 0) {
    push(
      "require-covered-files",
      "spec must declare `// covered_files: <path>, ...` in its header",
    );
  }
  if (header.lastCheckedSha === null) {
    push(
      "require-last-checked-sha",
      header.rawSha === null
        ? "spec must declare `// last_checked_sha: <git sha>` in its header"
        : `last_checked_sha '${header.rawSha}' is not a 7-40 char lowercase hex sha`,
    );
  }
  if (!root) return findings;

  for (const covered of header.coveredFiles) {
    if (covered.startsWith("/") || covered.includes("..")) {
      push(
        "covered-file-not-repo-relative",
        `covered file '${covered}' must be a repo-relative path`,
      );
    } else if (!existsSync(join(root, covered))) {
      push("covered-file-missing", `covered file '${covered}' does not exist on disk`);
    }
  }

  if (header.lastCheckedSha === null || !existsSync(join(root, ".git"))) return findings;
  if (!git(root, ["cat-file", "-e", `${header.lastCheckedSha}^{commit}`]).ok) {
    push(
      "last-checked-sha-unknown",
      `last_checked_sha ${header.lastCheckedSha} is not a commit in this repository`,
    );
    return findings;
  }
  const range = `${header.lastCheckedSha}..HEAD`;
  const specCommits = new Set(lines(git(root, ["log", "--format=%H", range, "--", file]).out));
  for (const covered of header.coveredFiles) {
    if (!existsSync(join(root, covered))) continue;
    const log = git(root, ["log", "--format=%H", range, "--", covered]);
    if (!log.ok) {
      push("drift-check-failed", `git log failed for covered file '${covered}'`);
      continue;
    }
    // A commit that touches both the covered file and the spec counts as re-verified.
    const drifted = lines(log.out).filter((sha) => !specCommits.has(sha));
    if (drifted.length > 0) {
      push(
        "spec-drift",
        `covered file '${covered}' changed in ${drifted[0]?.slice(0, 8) ?? "?"} after last_checked_sha ${header.lastCheckedSha}; re-verify the spec and bump last_checked_sha`,
      );
    }
  }
  return findings;
}

interface RunBlock {
  readonly name: string;
  readonly line: number;
  readonly body: string;
}

function extractRuns(codeLines: readonly string[]): RunBlock[] {
  const runs: RunBlock[] = [];
  let current: { name: string; line: number; body: string[] } | null = null;
  const flush = () => {
    if (current)
      runs.push({ name: current.name, line: current.line, body: current.body.join("\n") });
    current = null;
  };
  codeLines.forEach((code, i) => {
    const start = /^\s*run\s+([A-Za-z0-9_]+)\s*=/.exec(code);
    const otherDecl = /^\s*(val|def|pure|action|var|type|const|temporal|run|import|export)\b/.test(
      code,
    );
    if (start?.[1]) {
      flush();
      current = { name: start[1], line: i + 1, body: [code] };
    } else if (otherDecl || /^\s*}\s*$/.test(code)) {
      flush();
    } else if (current) {
      current.body.push(code);
    }
  });
  flush();
  return runs;
}

/** Audits one Quint spec. */
export function auditQuintSpec(
  relativePath: string,
  content: string,
  root?: string,
): VacuityFinding[] {
  const file = normalizePath(relativePath);
  const findings: VacuityFinding[] = [...auditSpecDriftHeader(file, content, root)];
  const codeLines = content.split(/\r?\n/).map(stripLineComment);
  const push = (line: number, rule: string, detail: string) =>
    findings.push({ file, line, rule, detail });

  let invLine = 0;
  codeLines.forEach((code, i) => {
    if (/\bval\s+inv\b/.test(code)) {
      invLine = i + 1;
      // `val inv = true`, possibly continued on the next line.
      const rhs = `${code} ${codeLines[i + 1] ?? ""}`.replace(/.*\bval\s+inv\s*=\s*/, "").trim();
      if (/^true\b\s*(\}|$|val|def|action|run)/.test(rhs) || /^true\s*$/.test(rhs)) {
        push(i + 1, "no-trivial-invariant", "invariant `inv` is trivially `true`");
      }
    }
    if (/\bassume\b/.test(code)) {
      push(i + 1, "no-assume", "`assume` is a proof bypass and is banned in formal specs");
    }
    if (/\.expect\s*\(\s*true\s*\)/.test(code)) {
      push(i + 1, "no-trivial-expect", "`.expect(true)` does not witness a meaningful state");
    }
    if (/\.expect\s*\(\s*not\s*\(\s*false\s*\)\s*\)/.test(code)) {
      push(i + 1, "no-trivial-expect", "`.expect(not(false))` is a tautology");
    }
  });
  if (invLine === 0) {
    push(
      1,
      "require-invariant",
      "spec must define `val inv` so model checking enforces a safety invariant",
    );
  }

  const runs = extractRuns(codeLines);
  const reach = runs.filter((r) => /ReachableTest$/.test(r.name));
  const reject = runs.filter((r) => /RejectTest$/.test(r.name));
  if (reach.length === 0) {
    push(
      1,
      "require-reachability-witness",
      "spec must define a `run *ReachableTest` proving the happy path is reachable",
    );
  }
  if (reject.length === 0) {
    push(
      1,
      "require-adversarial-witness",
      "spec must define a `run *RejectTest` proving adversarial steps are rejected",
    );
  }
  for (const r of [...reach, ...reject]) {
    if (!/\.expect\s*\(/.test(r.body)) {
      push(
        r.line,
        "witness-without-assertion",
        `witness '${r.name}' has no .expect(...) assertion`,
      );
    } else if (!/\binv\b/.test(r.body)) {
      push(
        r.line,
        "witness-does-not-check-inv",
        `witness '${r.name}' never asserts \`inv\` along the path`,
      );
    }
  }
  return findings;
}

/** Audits one Dafny spec. */
export function auditDafnySpec(
  relativePath: string,
  content: string,
  root?: string,
): VacuityFinding[] {
  const file = normalizePath(relativePath);
  const findings: VacuityFinding[] = [...auditSpecDriftHeader(file, content, root)];
  let hasEnsures = false;
  content
    .split(/\r?\n/)
    .map(stripLineComment)
    .forEach((code, i) => {
      const push = (rule: string, detail: string) =>
        findings.push({ file, line: i + 1, rule, detail });
      if (/\{:verify\s+false\}/i.test(code))
        push("no-verify-false", "`{:verify false}` bypasses verification");
      if (/\{:axiom\}/i.test(code))
        push("no-unproved-axiom", "`{:axiom}` introduces unproved assumptions");
      if (/\bassume\b/.test(code)) push("no-assume", "`assume` is a proof bypass");
      if (/\bensures\s+true\b/.test(code))
        push("no-trivial-ensures", "`ensures true` proves nothing");
      else if (/\bensures\s+\S+/.test(code)) hasEnsures = true;
    });
  if (!hasEnsures) {
    findings.push({
      file,
      line: 1,
      rule: "require-ensures",
      detail: "Dafny spec needs a non-trivial `ensures`",
    });
  }
  return findings;
}

/** The invariants manifest must keep checking `inv` and running witness tests. */
export function auditInvariantsManifest(manifestPath: string, content: string): VacuityFinding[] {
  const file = normalizePath(manifestPath);
  let parsed: { scripts?: Record<string, unknown> };
  try {
    parsed = JSON.parse(content) as { scripts?: Record<string, unknown> };
  } catch {
    return [{ file, line: 1, rule: "valid-manifest", detail: "invalid JSON" }];
  }
  const script = parsed.scripts?.["check:quint"];
  const checkQuint = typeof script === "string" ? script : "";
  const findings: VacuityFinding[] = [];
  if (!checkQuint.includes("--invariant=inv")) {
    findings.push({
      file,
      line: 1,
      rule: "quint-run-must-check-invariant",
      detail: "`check:quint` must pass `--invariant=inv`",
    });
  }
  if (!checkQuint.includes("quint test")) {
    findings.push({
      file,
      line: 1,
      rule: "quint-must-run-witness-tests",
      detail: "`check:quint` must run `quint test`",
    });
  }
  return findings;
}

/** Audits every formal spec and the runner manifest. Zero specs is itself a finding. */
export function checkFormalVacuity(root: string): {
  filesChecked: number;
  findings: VacuityFinding[];
} {
  const findings: VacuityFinding[] = [];
  let specs = 0;
  let filesChecked = 0;

  const manifest = join(root, "packages/invariants/package.json");
  if (existsSync(manifest)) {
    filesChecked += 1;
    findings.push(
      ...auditInvariantsManifest(relative(root, manifest), readFileSync(manifest, "utf8")),
    );
  } else {
    findings.push({
      file: "packages/invariants/package.json",
      line: 1,
      rule: "manifest-missing",
      detail: "invariants manifest missing",
    });
  }

  for (const [dir, ext, audit] of [
    ["packages/invariants/quint", ".qnt", auditQuintSpec],
    ["packages/invariants/dafny", ".dfy", auditDafnySpec],
  ] as const) {
    const full = join(root, dir);
    if (!existsSync(full)) continue;
    for (const entry of readdirSync(full).sort()) {
      if (!entry.endsWith(ext)) continue;
      const path = join(full, entry);
      specs += 1;
      filesChecked += 1;
      findings.push(...audit(relative(root, path), readFileSync(path, "utf8"), root));
    }
  }
  if (specs === 0) {
    findings.push({
      file: "packages/invariants",
      line: 1,
      rule: "no-specs",
      detail: "no formal specs found; refusing to pass vacuously",
    });
  }
  return { filesChecked, findings };
}

if (import.meta.main) {
  const root = resolve(import.meta.dir, "..");
  const { filesChecked, findings } = checkFormalVacuity(root);
  for (const f of findings) console.error(`${f.file}:${String(f.line)} [${f.rule}] ${f.detail}`);
  if (findings.length > 0) {
    console.error(
      `formal-vacuity: ${String(findings.length)} finding(s) across ${String(filesChecked)} files`,
    );
    process.exit(1);
  }
  console.log(`formal-vacuity: OK across ${String(filesChecked)} files (specs + manifest)`);
}
