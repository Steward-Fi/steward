/**
 * `bun scripts/check-dafny-soundness.ts <file.dfy>...`
 *
 * Second and third layer behind the textual rules of check-formal-vacuity.ts.
 * Both read Dafny's own view of the program, so neither depends on this
 * repository's tokenizer agreeing with Dafny about the source text:
 *
 * 1. `dafny audit` must report zero findings (axioms, assumptions, external
 *    or bodyless declarations). Never run with `--allow-axioms`.
 * 2. `dafny resolve --rprint` prints the resolved program, which must contain
 *    no callable without a body, no axiom and no unchecked witness
 *    (`auditResolvedDafny`). This closes what Dafny 4.11 accepts silently and
 *    `dafny audit` does not report, such as a bodyless lemma in a
 *    `replaceable module`.
 *
 * Exit 0 clean, 1 findings, 2 could not decide (fail closed).
 */
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { auditResolvedDafny, type VacuityFinding } from "./check-formal-vacuity";

export interface DafnyRun {
  readonly exitCode: number;
  readonly output: string;
}
export type DafnyRunner = (args: readonly string[]) => DafnyRun;

const AUDIT_SUMMARY = /^Dafny auditor completed with (\d+) findings$/gm;

/** Findings of `dafny audit` for all files. Anything unexpected is a finding. */
export function auditFindings(files: readonly string[], run: DafnyRunner): string[] {
  const { exitCode, output } = run(["audit", ...files]);
  const summaries = [...output.matchAll(AUDIT_SUMMARY)];
  const count = summaries.length === 1 ? Number(summaries[0]?.[1]) : Number.NaN;
  if (exitCode === 0 && count === 0 && !/\b(?:Warning|Error)\b/.test(output)) return [];
  const lines = output.split("\n").filter((line) => /\b(?:Warning|Error)\b/.test(line));
  return [
    `dafny audit: exit ${String(exitCode)}, ${Number.isNaN(count) ? "no single summary line" : `${String(count)} finding(s)`}`,
    ...lines,
  ];
}

/** Findings in the resolved form of one file. */
export function resolvedFindings(
  file: string,
  run: DafnyRunner,
  workDir: string,
): VacuityFinding[] {
  const printed = join(workDir, "resolved.dfy");
  rmSync(printed, { force: true });
  const { exitCode, output } = run(["resolve", "--rprint", printed, file]);
  let text: string;
  try {
    text = readFileSync(printed, "utf8");
  } catch {
    text = "";
  }
  if (exitCode !== 0 || text.trim() === "") {
    const detail = `dafny resolve exit ${String(exitCode)}: ${output.trim().split("\n")[0] ?? ""}`;
    return [{ file, line: 1, rule: "dafny-resolve-failed", detail }];
  }
  return auditResolvedDafny(file, text);
}

if (import.meta.main) {
  const files = process.argv.slice(2);
  if (files.length === 0) {
    console.error("usage: check-dafny-soundness.ts <file.dfy>...");
    process.exit(2);
  }
  const run: DafnyRunner = (args) => {
    const res = Bun.spawnSync(["dafny", ...args], { stdout: "pipe", stderr: "pipe" });
    const text = (bytes: Uint8Array) => new TextDecoder().decode(bytes);
    return { exitCode: res.exitCode, output: text(res.stdout) + text(res.stderr) };
  };
  const workDir = mkdtempSync(join(tmpdir(), "stwd-dafny-"));
  let failed = false;
  try {
    for (const line of auditFindings(files, run)) {
      failed = true;
      console.error(line);
    }
    for (const file of files) {
      for (const f of resolvedFindings(file, run, workDir)) {
        failed = true;
        console.error(`${f.file}: resolved line ${String(f.line)} [${f.rule}] ${f.detail}`);
      }
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
  if (failed) process.exit(1);
  console.log(
    `dafny-soundness: OK, zero audit findings and every declaration has a body (${String(files.length)} file(s))`,
  );
}
