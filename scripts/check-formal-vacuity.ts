/**
 * `bun scripts/check-formal-vacuity.ts`
 *
 * Static anti-vacuity and spec-drift audit for formal specifications under
 * `packages/invariants/` (Quint `.qnt`, and Dafny `.dfy`).
 *
 * A spec fails when it could pass trivially or has silently drifted:
 * - missing `// covered_files:` header, or a covered path that does not exist
 * - missing / invalid `// last_checked_sha:` (must resolve to a git commit)
 * - drift: a covered file changed after `last_checked_sha` in a commit that did
 *   not also touch the spec
 * - proof bypasses (`assume`, `{:verify false}`, `{:axiom}`, `decreases *`) or tautologies
 *   (`val inv = true`, `.expect(true)`, `ensures true`)
 * - Dafny text this scanner cannot tokenize, or a Dafny construct that may omit
 *   bodies silently (see docs/playbooks/formal-verification.md)
 * - no `val inv` state invariant
 * - no reachability witness (`run *ReachableTest`) or no adversarial witness
 *   (`run *RejectTest`), or a witness without any `.expect(...)` assertion
 * - the invariants manifest stops checking `--invariant=inv` / `quint test`
 *
 * `--pr-range <base>..<head>` is the pre-merge drift guard: it fails when the
 * range changes a covered file without touching the covering spec, and fails
 * closed when either end of the range cannot be resolved.
 *
 * `--suggest-remap <spec>` is a report-only helper for a pin that a history
 * rewrite left unreachable. It never edits the spec. See packages/invariants/DRIFT.md.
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

/** A place where the Dafny text does not follow the lexical grammar this scanner knows. */
export interface DafnyLexError {
  readonly line: number;
  readonly detail: string;
}

const DAFNY_ID_START = /[A-Za-z_?']/;
const DAFNY_ID_CHAR = /[A-Za-z0-9_?']/;
const DAFNY_ESCAPE = /^\\(?:['"\\0nrt]|U\{[0-9A-Fa-f]{1,6}\})/;
const DAFNY_NUMBER =
  /^(?:0x[0-9A-Fa-f](?:_?[0-9A-Fa-f])*|[0-9](?:_?[0-9])*(?:\.[0-9](?:_?[0-9])*)?(?:e[+-]?[0-9]+)?)/;

/**
 * Tokenizes Dafny 4.11 text (reference manual section 2, checked against the
 * 4.11 scanner) and blanks every comment, string and character literal, so the
 * rules below see code only. Line breaks are kept, so offsets map to lines.
 *
 * - `//` ends at LF or CR; `/* *\/` nests; neither starts inside a literal.
 * - `"..."` takes the escapes of DAFNY_ESCAPE and no raw line break; `@"..."`
 *   is verbatim, ends at a lone quote and writes a quote as two.
 * - A quote may start an identifier (`'a`, `x'`, `x''`, `'ab'`) or a character
 *   literal (`'a'`, `'\n'`, `'\''`, `'\"'`, `'\U{22}'`). As in the scanner the
 *   longest match wins, and a tie is a character literal.
 *
 * Text outside this grammar is reported instead of guessed at: a token boundary
 * this scanner gets wrong could hide a proof bypass from every rule.
 */
export function lexDafny(content: string): { code: string; errors: DafnyLexError[] } {
  const out = content.split("");
  const errors: DafnyLexError[] = [];
  const n = content.length;
  const fail = (at: number, detail: string) =>
    errors.push({ line: content.slice(0, at).split("\n").length, detail });
  const blank = (from: number, to: number) => {
    for (let j = from; j < to; j++) if (out[j] !== "\n" && out[j] !== "\r") out[j] = " ";
  };
  const escapeLength = (at: number) =>
    DAFNY_ESCAPE.exec(content.slice(at, at + 10))?.[0].length ?? 0;
  /** End of the character literal opening at `at`, or -1 if there is none. */
  const charLiteralEnd = (at: number): number => {
    let j = at + 1;
    if (content[j] === "\\") {
      const length = escapeLength(j);
      if (length === 0) return -1;
      j += length;
    } else {
      const point = content.codePointAt(j);
      if (point === undefined || point === 0x27 || point === 0x0a || point === 0x0d) return -1;
      j += point > 0xffff ? 2 : 1;
    }
    return content[j] === "'" ? j + 1 : -1;
  };
  let i = 0;
  while (i < n) {
    const start = i;
    const c = content.charAt(i);
    if (content.startsWith("//", i)) {
      while (i < n && content[i] !== "\n" && content[i] !== "\r") i++;
      blank(start, i);
    } else if (content.startsWith("/*", i)) {
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (content.startsWith("/*", i)) {
          depth++;
          i += 2;
        } else if (content.startsWith("*/", i)) {
          depth--;
          i += 2;
        } else i++;
      }
      if (depth > 0) fail(start, "unterminated block comment");
      blank(start, i);
    } else if (content.startsWith('@"', i)) {
      i += 2;
      let closed = false;
      while (i < n && !closed) {
        if (content.startsWith('""', i)) i += 2;
        else closed = content[i++] === '"';
      }
      if (!closed) fail(start, "unterminated verbatim string");
      blank(start, i);
    } else if (c === '"') {
      i++;
      let closed = false;
      while (i < n && !closed) {
        const ch = content[i];
        if (ch === "\\") {
          const length = escapeLength(i);
          if (length === 0) fail(i, "unknown escape in a string literal");
          i += length === 0 ? 2 : length;
        } else {
          if (ch === "\n" || ch === "\r") fail(i, "line break in a string literal");
          closed = ch === '"';
          i++;
        }
      }
      if (!closed) fail(start, "unterminated string literal");
      blank(start, i);
    } else if (DAFNY_ID_START.test(c)) {
      i++;
      while (i < n && DAFNY_ID_CHAR.test(content.charAt(i))) i++;
      const literalEnd = c === "'" ? charLiteralEnd(start) : -1;
      if (literalEnd >= i) {
        i = literalEnd;
        blank(start, i);
      }
    } else if (/[0-9]/.test(c)) {
      i += DAFNY_NUMBER.exec(content.slice(i))?.[0].length ?? 1;
      if (i < n && DAFNY_ID_CHAR.test(content.charAt(i)))
        fail(i, "identifier character directly after a numeric literal");
    } else {
      const code = c.charCodeAt(0);
      if (c === "\\") fail(i, "backslash outside a literal");
      else if (code > 0x7e || (code < 0x20 && c !== "\t" && c !== "\n" && c !== "\r"))
        fail(i, "character outside the Dafny alphabet outside a literal or comment");
      i++;
    }
  }
  return { code: out.join(""), errors };
}

/**
 * Regex source matching any of `words` as a whole Dafny token. `\b` is wrong
 * for Dafny: `?` and `'` are identifier characters, so `method?` and `lemma'`
 * are ordinary names, not keywords.
 */
const dafnyWord = (words: string) => `(?<![A-Za-z0-9_?'])(?:${words})(?![A-Za-z0-9_?'])`;
const dafnyWords = (words: string, flags = "g") => new RegExp(dafnyWord(words), flags);

/** Bodyless `reveal_` lemma Dafny 4.11 generates for an `opaque` function. */
const GENERATED_REVEAL =
  /^\s*static lemma \{:axiom\} \{:auto_generated\} \{:opaque_reveal\} \{:verify false\} \{:revealedFunction [A-Za-z0-9_?']+\} reveal_[A-Za-z0-9_?']+\(\)$/;
const CALLABLE = dafnyWords("lemma|method|function|predicate|constructor|iterator", "");
const BY_METHOD = new RegExp(String.raw`${dafnyWord("by")}\s+${dafnyWord("method")}`, "g");
const BODYLESS_MODULE = new RegExp(
  String.raw`${dafnyWord("abstract|replaceable")}\s+${dafnyWord("module")}|${dafnyWord("replaces")}`,
);
const WITNESS_STAR = String.raw`${dafnyWord("witness")}\s*\*`;

/**
 * Audits the program `dafny resolve --rprint` prints: Dafny's own parse, after
 * refinement and attribute rewriting, in the printer's fixed layout (a body
 * brace alone on a line at the indentation of its declaration, clauses deeper).
 *
 * Every callable must have a body. Dafny 4.11 accepts some without one and
 * without a warning, each of which can hand out `false`: members of a
 * `replaceable` or `abstract` module, instance members of a trait, and lemmas
 * or functions that only return a value of a possibly empty type.
 */
export function auditResolvedDafny(file: string, printed: string): VacuityFinding[] {
  const { code, errors } = lexDafny(printed);
  const findings: VacuityFinding[] = errors.map((e) => ({
    file,
    line: e.line,
    rule: "unlexable-dafny",
    detail: e.detail,
  }));
  const raw = printed.split("\n");
  const lines = code.split("\n");
  const indent = (text: string) => text.length - text.trimStart().length;
  const push = (index: number, rule: string, detail: string) =>
    findings.push({ file, line: index + 1, rule, detail });
  // First non-blank line after `index` at or left of `column`; -1 for any line.
  const nextLine = (index: number, column: number): string | undefined => {
    for (let j = index + 1; j < lines.length; j++) {
      const candidate = lines[j] ?? "";
      if (candidate.trim() !== "" && (column < 0 || indent(candidate) <= column)) return candidate;
    }
    return undefined;
  };
  for (const [index, line] of lines.entries()) {
    if (GENERATED_REVEAL.test(raw[index] ?? "")) {
      const next = nextLine(index, -1);
      if (next === undefined || indent(next) <= indent(line)) continue;
    }
    if (/\{\s*:\s*axiom\b/.test(line))
      push(index, "no-unproved-axiom", `axiom in the resolved program: ${line.trim()}`);
    if (BODYLESS_MODULE.test(line))
      push(index, "no-abstract-module", `module without bodies: ${line.trim()}`);
    if (new RegExp(WITNESS_STAR).test(line))
      push(index, "no-unchecked-witness", "`witness *` leaves the type possibly empty");
    if (!CALLABLE.test(line.replace(BY_METHOD, ""))) continue;
    const after = nextLine(index, indent(line));
    if (after === undefined || after.trim() !== "{" || indent(after) !== indent(line))
      push(index, "require-body", `declaration without a body: ${line.trim()}`);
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
  // Preserve line numbers and token boundaries across comments and newlines.
  const { code, errors } = lexDafny(content);
  for (const e of errors) {
    findings.push({ file, line: e.line, rule: "unlexable-dafny", detail: e.detail });
  }
  const reject = (pattern: RegExp, rule: string, detail: string) => {
    for (const match of code.matchAll(pattern)) {
      findings.push({ file, line: code.slice(0, match.index).split("\n").length, rule, detail });
    }
  };
  // Dafny 4.11 Ref sections 11 and 13.6 (audit). Prefix attributes are
  // rewritten to legacy ones, sometimes under different names (@VerifyOnly).
  // Reject verification controls outright rather than parse their arguments.
  // Deliberately `\b`, stricter than Dafny: `{:axiom?}` is rejected too.
  const forbidAttribute = (names: string, rule: string, detail: string) =>
    reject(new RegExp(String.raw`(?:\{\s*:\s*|@\s*)(?:${names})\b`, "gi"), rule, detail);
  forbidAttribute("axiom", "no-unproved-axiom", "axioms introduce unproved facts");
  forbidAttribute("verify", "no-verify-false", "verification must not be overridden");
  forbidAttribute(
    "only|VerifyOnly|selective_checking|start_checking_here",
    "no-selective-verification",
    "selective checking can turn other assertions or entire declarations into assumptions",
  );
  forbidAttribute(
    "extern|synthesize",
    "no-external-contract",
    "external or synthesized bodies do not prove their contracts",
  );
  forbidAttribute(
    "assumption|assume_concurrent",
    "no-assumed-state",
    "ghost state and concurrency safety must not be assumed",
  );
  forbidAttribute(
    "termination|AssumeCrossModuleTermination",
    "no-assumed-termination",
    "cross-module termination must not be assumed",
  );
  forbidAttribute(
    "ignore|verified_under",
    "no-ignored-proof",
    "declarations must not be ignored or marked previously verified",
  );
  forbidAttribute(
    "options|nowarn",
    "no-verifier-options",
    "keep verifier options and warning policy under gate control",
  );
  // Fuel only affects completeness. Banned because no proof here needs it;
  // if one does, allow raising it rather than routing around this rule.
  forbidAttribute("fuel", "no-custom-fuel", "use the default recursive unfolding limits");
  reject(dafnyWords("assume"), "no-assume", "`assume` is a proof bypass");
  reject(
    dafnyWords("expect"),
    "no-expect",
    "`expect` is checked at runtime but assumed during verification",
  );
  reject(
    dafnyWords("include"),
    "no-include",
    "included files can escape verification and the drift audit",
  );
  reject(
    new RegExp(String.raw`${dafnyWord("abstract")}\s+${dafnyWord("module")}`, "g"),
    "no-abstract-module",
    "abstract modules permit contracts without bodies",
  );
  // Dafny 4.11 warns about no missing body in a replaceable module, and
  // `dafny audit` reports none either.
  reject(
    dafnyWords("replaceable|replaces"),
    "no-replaceable-module",
    "replaceable modules permit contracts without bodies, with no warning",
  );
  reject(
    dafnyWords("trait"),
    "no-trait",
    "instance members of a trait may omit their bodies with no warning",
  );
  reject(
    dafnyWords("iterator"),
    "no-iterator",
    "the members Dafny generates for an iterator are axioms",
  );
  reject(
    new RegExp(WITNESS_STAR, "g"),
    "no-unchecked-witness",
    "`witness *` leaves the type possibly empty, which makes properties over it vacuous",
  );
  reject(
    new RegExp(String.raw`${dafnyWord("decreases")}\s*\*`, "g"),
    "no-decreases-star",
    "`decreases *` disables termination checking",
  );
  // Only whole literal clauses, not e.g. `requires 0 == 1 + x` or a
  // disjunction. This is a lint, not a general satisfiability check.
  const literalRequires = new RegExp(
    String.raw`${dafnyWord("requires")}\s*(?:\(\s*)*(?:${dafnyWord("false")}|([0-9]+)\s*==\s*([0-9]+))(?:\s*\))*\s*(?=$|\{|${dafnyWord("requires|ensures|reads|modifies|decreases")})`,
    "g",
  );
  for (const match of code.matchAll(literalRequires)) {
    if (match[1] !== undefined && match[2] !== undefined && BigInt(match[1]) === BigInt(match[2]))
      continue;
    findings.push({
      file,
      line: code.slice(0, match.index).split("\n").length,
      rule: "no-impossible-requires",
      detail: "a contradictory precondition makes the proof vacuous",
    });
  }
  const trivial = new RegExp(
    String.raw`${dafnyWord("ensures")}\s*(?:\(\s*)*${dafnyWord("true")}`,
    "g",
  );
  reject(trivial, "no-trivial-ensures", "`ensures true` proves nothing");
  const hasEnsures = new RegExp(String.raw`${dafnyWord("ensures")}\s*\S`).test(
    code.replace(trivial, ""),
  );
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

/** Formal spec locations shared by the full audit, the PR guard and the remap helper. */
export const SPEC_DIRS = [
  ["packages/invariants/quint", ".qnt"],
  ["packages/invariants/dafny", ".dfy"],
] as const;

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

  for (const [dir, ext] of SPEC_DIRS) {
    const audit = ext === ".qnt" ? auditQuintSpec : auditDafnySpec;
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

/** Outcome of a CLI mode: exit 0 ok, 1 findings, 2 could not decide (fail closed). */
export interface ModeResult {
  readonly exitCode: 0 | 1 | 2;
  readonly out: readonly string[];
  readonly err: readonly string[];
}

// Covered paths are file names, never pathspec magic (`*`, `?`, `[`, leading `:`).
const LITERAL = "--literal-pathspecs";

function gitBytes(root: string, args: readonly string[]): Uint8Array | null {
  const res = Bun.spawnSync(["git", LITERAL, ...args], {
    cwd: root,
    stdout: "pipe",
    stderr: "pipe",
  });
  return res.exitCode === 0 ? res.stdout : null;
}

function nulList(bytes: Uint8Array): string[] {
  return new TextDecoder()
    .decode(bytes)
    .split("\0")
    .filter((s) => s.length > 0);
}

/** Resolves a user-supplied revision to a full commit sha, or null. Option-shaped input is refused. */
function resolveCommit(root: string, rev: string): string | null {
  if (rev.length === 0 || rev.startsWith("-")) return null;
  const res = git(root, [
    "rev-parse",
    "--verify",
    "--quiet",
    "--end-of-options",
    `${rev}^{commit}`,
  ]);
  const sha = res.out.trim();
  return res.ok && /^[0-9a-f]{40}$/.test(sha) ? sha : null;
}

/** Lists formal specs present in a commit's tree. */
function specsAt(root: string, commit: string): string[] | null {
  const bytes = gitBytes(root, [
    "ls-tree",
    "-r",
    "-z",
    "--name-only",
    commit,
    "--",
    ...SPEC_DIRS.map(([dir]) => dir),
  ]);
  if (bytes === null) return null;
  return nulList(bytes).filter((p) =>
    SPEC_DIRS.some(([dir, ext]) => p.startsWith(`${dir}/`) && p.endsWith(ext)),
  );
}

const SHALLOW =
  "history too shallow to suggest a remap; fetch full history (git fetch --unshallow) and rerun";

/** False for shallow or grafted repositories, where parent links are truncated or rewritten. */
export function historyComplete(root: string): boolean {
  const shallow = git(root, ["rev-parse", "--is-shallow-repository"]);
  if (!shallow.ok || shallow.out.trim() !== "false") return false;
  const grafts = git(root, ["rev-parse", "--git-path", "info/grafts"]);
  return grafts.ok && !existsSync(resolve(root, grafts.out.trim()));
}

/**
 * Pre-merge drift guard. For `<base>..<head>` (diffed from their merge base,
 * like the PR view), every spec in the head tree whose covered file changed
 * must itself be changed in the same range.
 */
export function checkPrRange(root: string, range: string): ModeResult {
  const fail = (msg: string): ModeResult => ({
    exitCode: 2,
    out: [],
    err: [`formal-drift-pr: ${msg}; refusing to pass without a resolvable PR range`],
  });
  const parts = range.split("..");
  if (parts.length !== 2 || range.includes("...")) {
    return fail(`expected <base>..<head>, got '${range}'`);
  }
  const [baseRev = "", headRev = ""] = parts;
  // Truncated history can hide the true merge base, and a wrong base can hide a change.
  if (!historyComplete(root)) {
    return fail("history is shallow or grafted; fetch full history (git fetch --unshallow)");
  }
  const base = resolveCommit(root, baseRev);
  if (base === null) return fail(`base '${baseRev}' does not resolve to a commit`);
  const head = resolveCommit(root, headRev);
  if (head === null) return fail(`head '${headRev}' does not resolve to a commit`);
  const mb = git(root, ["merge-base", base, head]);
  const mergeBase = mb.out.trim();
  if (!mb.ok || !/^[0-9a-f]{40}$/.test(mergeBase))
    return fail(`no merge base for ${base}..${head}`);

  // --no-renames reports both sides of a rename, so moving a covered file counts as changing it.
  const diff = gitBytes(root, ["diff", "--name-only", "--no-renames", "-z", mergeBase, head]);
  if (diff === null) return fail(`git diff ${mergeBase}..${head} failed`);
  const changed = new Set(nulList(diff));
  const specs = specsAt(root, head);
  if (specs === null) return fail(`cannot list specs at ${head}`);

  const err: string[] = [];
  for (const spec of specs) {
    if (changed.has(spec)) continue;
    const content = gitBytes(root, ["show", `${head}:${spec}`]);
    if (content === null) return fail(`cannot read ${spec} at ${head}`);
    const header = parseDriftHeader(new TextDecoder().decode(content));
    const name = spec.slice(spec.lastIndexOf("/") + 1);
    for (const covered of header.coveredFiles) {
      if (!changed.has(covered)) continue;
      err.push(
        `${name} covers ${covered} (changed in this PR) but its header was not updated; re-verify the model against the diff and bump last_checked_sha, or remodel`,
      );
    }
  }
  const scope = `${String(changed.size)} changed file(s), ${String(specs.length)} spec(s), ${mergeBase.slice(0, 8)}..${head.slice(0, 8)}`;
  if (err.length > 0) {
    return {
      exitCode: 1,
      out: [],
      err: [...err, `formal-drift-pr: ${String(err.length)} finding(s); ${scope}`],
    };
  }
  return { exitCode: 0, out: [`formal-drift-pr: OK; ${scope}`], err: [] };
}

/**
 * Report-only remap helper. Finds the commit on HEAD's first-parent history
 * that last changed any covered file, i.e. the earliest commit after which
 * every covered blob equals HEAD's. It never edits the spec: a pin is a claim
 * that the operator re-verified the model, so the remap stays a human decision.
 */
export function suggestRemap(root: string, specArg: string): ModeResult {
  const fail = (msg: string): ModeResult => ({
    exitCode: 2,
    out: [],
    err: [`suggest-remap: ${msg}`],
  });
  // A shallow boundary looks like a root commit, so first-parent history would
  // attribute every covered file to it. Refuse rather than guess.
  if (!historyComplete(root)) return fail(SHALLOW);
  const head = resolveCommit(root, "HEAD");
  if (head === null) return fail("HEAD does not resolve to a commit");
  const specs = specsAt(root, head) ?? [];
  const spec = specs.find(
    (p) =>
      p === specArg ||
      p.slice(p.lastIndexOf("/") + 1) === specArg ||
      p.slice(p.lastIndexOf("/") + 1).replace(/\.(qnt|dfy)$/, "") === specArg,
  );
  if (spec === undefined) return fail(`no spec '${specArg}' at HEAD`);
  const content = gitBytes(root, ["show", `${head}:${spec}`]);
  if (content === null) return fail(`cannot read ${spec} at HEAD`);
  const header = parseDriftHeader(new TextDecoder().decode(content));
  if (header.coveredFiles.length === 0) return fail(`${spec} declares no covered_files`);

  const blobs = (commit: string): string | null => {
    const bytes = gitBytes(root, ["ls-tree", "-z", commit, "--", ...header.coveredFiles]);
    return bytes === null ? null : nulList(bytes).sort().join("\n");
  };
  const headBlobs = blobs(head);
  const lsCount = headBlobs === null || headBlobs === "" ? 0 : headBlobs.split("\n").length;
  if (headBlobs === null || lsCount !== header.coveredFiles.length) {
    return fail(`not every covered file of ${spec} exists at HEAD`);
  }
  const walk = git(root, [
    LITERAL,
    "rev-list",
    "--first-parent",
    "-n",
    "1",
    head,
    "--",
    ...header.coveredFiles,
  ]);
  const last = walk.out.trim();
  if (!walk.ok || !/^[0-9a-f]{40}$/.test(last)) {
    return fail(`git rev-list over the covered files of ${spec} failed`);
  }
  // A parentless candidate cannot be told apart from a graft or truncated root.
  const parents = git(root, ["rev-list", "--parents", "-n", "1", last]);
  if (!parents.ok || parents.out.trim().split(/\s+/).length < 2) return fail(SHALLOW);
  if (blobs(last) !== headBlobs) {
    return fail(
      `could not find a first-parent commit whose covered blobs equal HEAD's for ${spec}`,
    );
  }
  const pin = header.rawSha ?? "(none)";
  const pinCommit =
    header.lastCheckedSha === null ? null : resolveCommit(root, header.lastCheckedSha);
  let pinState = "is not a commit in this repository";
  if (pinCommit !== null) {
    const anc = Bun.spawnSync(["git", LITERAL, "merge-base", "--is-ancestor", pinCommit, head], {
      cwd: root,
      stdout: "ignore",
      stderr: "ignore",
    }).exitCode;
    if (anc !== 0 && anc !== 1) return fail(`git merge-base --is-ancestor failed for ${spec}`);
    pinState =
      anc === 0
        ? `resolves to ${pinCommit.slice(0, 8)}, an ancestor of HEAD; no remap is needed`
        : `resolves to ${pinCommit.slice(0, 8)}, which is not an ancestor of HEAD`;
  }
  const subject = git(root, ["log", "-1", "--format=%s", last]).out.trim();
  return {
    exitCode: 0,
    out: [
      `suggest-remap: ${spec} last_checked_sha ${pin} ${pinState}`,
      `suggest-remap: candidate ${last} (${subject})`,
      `suggest-remap: covered-file blobs at ${last.slice(0, 8)} are byte-identical to HEAD ${head.slice(0, 8)} for: ${header.coveredFiles.join(", ")}`,
      "suggest-remap: report only, nothing was edited. Remap only after confirming the tree you reviewed has these same blobs; a pin bump is a claim.",
    ],
    err: [],
  };
}

function runMode(result: ModeResult): never {
  for (const line of result.out) console.log(line);
  for (const line of result.err) console.error(line);
  process.exit(result.exitCode);
}

if (import.meta.main) {
  const root = resolve(import.meta.dir, "..");
  const [mode, arg, ...rest] = Bun.argv.slice(2);
  if (mode !== undefined) {
    if (arg === undefined || rest.length > 0) {
      runMode({
        exitCode: 2,
        out: [],
        err: [
          `usage: check-formal-vacuity.ts [--pr-range <base>..<head> | --suggest-remap <spec>]`,
        ],
      });
    }
    if (mode === "--pr-range") runMode(checkPrRange(root, arg ?? ""));
    if (mode === "--suggest-remap") runMode(suggestRemap(root, arg ?? ""));
    runMode({ exitCode: 2, out: [], err: [`unknown option '${mode}'`] });
  }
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
