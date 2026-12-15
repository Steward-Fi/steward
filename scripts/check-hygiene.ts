/**
 * `bun scripts/check-hygiene.ts [--diff <base>] [--json]`
 *
 * Deterministic leak scanner over git-tracked files. Blocks private or
 * internal references from landing in this public repository:
 *
 * - unrelated private business / deal names
 * - developer-local home directories (`/Users/<name>/`, `/home/<name>/` other
 *   than well-known service accounts)
 * - internal chat channel tags
 * - internal assistant runtime names and their local state directories
 * - AI co-author commit trailers
 *
 * Every forbidden token is assembled from fragments at runtime so this file
 * never matches its own rules. Pre-existing occurrences that predate the
 * scanner are pinned in `BASELINE` by (rule, file); a NEW file tripping a rule,
 * or a new rule hit in a file not on the baseline, fails the scan.
 *
 * `--diff <base>` restricts the scan to files changed in `<base>...HEAD` plus
 * uncommitted changes, and ignores the baseline (new work must be clean).
 */
import { closeSync, fstatSync, openSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

export interface HygieneViolation {
  readonly file: string;
  readonly line: number;
  readonly rule: string;
  readonly detail: string;
}

interface HygieneRule {
  readonly id: string;
  readonly pattern: RegExp;
  readonly detail: string;
}

const j = (...parts: string[]) => parts.join("");
const alt = (words: readonly string[]) => words.join("|");

const PRIVATE_BUSINESS = [
  j("str", "ata", "\\s*res", "erve"),
  j("str", "ata", "res", "erve"),
  j("nin", "th", "[\\s_-]?", "rock"),
  j("deal", "[\\s_-]?", "token"),
  j("mine", "xio"),
  j("smart", "\\s*money\\s*fin"),
  j("royal", "\\s*ha", "ven"),
  j("flare", "works"),
];

const RUNTIME_NAMES = [
  j("molt", "bot"),
  j("\\.oc", "platform"),
  j("oc", "platform\\.json"),
  j("clawd", "bot"),
  j("open", "claw"),
  j("anthropic", "-proxy/"),
  j("openai", "-pool/"),
  j("agy", "/gemini"),
];

const SERVICE_HOMES = ["steward", "monero", "node", "runner", "app", "user", "bun"];

export const RULES: readonly HygieneRule[] = [
  {
    id: "private-business-name",
    pattern: new RegExp(`\\b(?:${alt(PRIVATE_BUSINESS)})`, "i"),
    detail: "reference to an unrelated private business or deal",
  },
  {
    id: "local-home-path",
    pattern: new RegExp(
      `(?:/${j("Us", "ers")}/[A-Za-z0-9._-]+/|/${j("ho", "me")}/(?!(?:${alt(SERVICE_HOMES)})/)[a-z0-9._-]+/)`,
    ),
    detail: "developer-local home directory path",
  },
  {
    id: "internal-channel-tag",
    pattern: new RegExp(`(?:^|[\\s(\`'"])#${j("c", "c")}-[a-z0-9-]+`, "i"),
    detail: "internal chat channel tag",
  },
  {
    id: "internal-runtime-name",
    pattern: new RegExp(`(?:${alt(RUNTIME_NAMES)})`, "i"),
    detail: "internal assistant runtime name or local state path",
  },
  {
    id: "ai-coauthor-trailer",
    pattern: new RegExp(
      `${j("Co-auth", "ored-by")}:.*(?:${alt([j("anthr", "opic"), j("open", "ai"), j("cla", "ude"), j("copi", "lot"), j("gem", "ini"), j("so", "l@")])})`,
      "i",
    ),
    detail: "AI co-author trailer",
  },
];

/**
 * Occurrences that predate this scanner, pinned per (rule, file). Shrink this
 * list as files are cleaned; never grow it to admit new work.
 */
export const BASELINE: Readonly<Record<string, readonly string[]>> = {
  "local-home-path": [
    "docs/audits/privy-red-team-2026-06-03.md",
    "docs/audits/privy-red-team-2026-06-04.md",
    "docs/audits/privy-validation-matrix.md",
    "docs/audits/webhook-red-team.md",
  ],
  "internal-runtime-name": [
    ".github/workflows/sweep-builder-fees.yml",
    "docs/archive/REPO-CLEANUP-PLAN.md",
    "scripts/sweep-builder-fees.ts",
  ],
};

const SKIP_FILES = new Set(["bun.lock"]);
const SKIP_EXT =
  /\.(png|jpe?g|gif|webp|ico|svg|woff2?|ttf|otf|pdf|zip|gz|wasm|lock|jar|keystore)$/i;
const MAX_BYTES = 2 * 1024 * 1024;

function git(root: string, args: readonly string[]): string {
  const res = Bun.spawnSync(["git", ...args], { cwd: root, stdout: "pipe", stderr: "pipe" });
  if (res.exitCode !== 0) {
    throw new Error(`git ${args.join(" ")} failed: ${new TextDecoder().decode(res.stderr)}`);
  }
  return new TextDecoder().decode(res.stdout);
}

function splitZ(out: string): string[] {
  return out.split("\0").filter((s) => s.length > 0);
}

/** Tracked files (plus untracked, non-ignored files so new work is scanned before commit). */
export function listCandidateFiles(root: string, diffBase?: string): string[] {
  const files = new Set<string>();
  if (diffBase) {
    for (const f of splitZ(
      git(root, ["diff", "-z", "--name-only", "--diff-filter=ACMR", `${diffBase}...HEAD`]),
    ))
      files.add(f);
    for (const f of splitZ(git(root, ["diff", "-z", "--name-only", "--diff-filter=ACMR", "HEAD"])))
      files.add(f);
  } else {
    for (const f of splitZ(git(root, ["ls-files", "-z"]))) files.add(f);
  }
  for (const f of splitZ(git(root, ["ls-files", "-z", "--others", "--exclude-standard"])))
    files.add(f);
  return [...files].sort();
}

/** Scans text content for rule hits. */
export function scanContent(file: string, content: string): HygieneViolation[] {
  const out: HygieneViolation[] = [];
  content.split(/\r?\n/).forEach((line, i) => {
    for (const rule of RULES) {
      if (rule.pattern.test(line)) {
        out.push({ file, line: i + 1, rule: rule.id, detail: rule.detail });
      }
    }
  });
  return out;
}

export function scanRepository(
  root: string,
  opts: { diffBase?: string; useBaseline?: boolean } = {},
): { filesScanned: number; violations: HygieneViolation[] } {
  const useBaseline = opts.useBaseline ?? opts.diffBase === undefined;
  const violations: HygieneViolation[] = [];
  let filesScanned = 0;
  for (const rel of listCandidateFiles(root, opts.diffBase)) {
    if (SKIP_FILES.has(rel.split("/").pop() ?? "") || SKIP_EXT.test(rel)) continue;
    const full = join(root, rel);
    let fd: number;
    try {
      fd = openSync(full, "r");
    } catch {
      continue;
    }
    let content: string;
    try {
      const st = fstatSync(fd);
      if (!st.isFile() || st.size > MAX_BYTES) continue;
      content = readFileSync(fd, "utf8");
    } finally {
      closeSync(fd);
    }
    if (content.includes("\0")) continue;
    filesScanned += 1;
    for (const v of scanContent(rel, content)) {
      if (useBaseline && (BASELINE[v.rule] ?? []).includes(v.file)) continue;
      violations.push(v);
    }
  }
  return { filesScanned, violations };
}

if (import.meta.main) {
  const args = process.argv.slice(2);
  const diffIdx = args.indexOf("--diff");
  const diffBase = diffIdx >= 0 ? args[diffIdx + 1] : undefined;
  if (diffIdx >= 0 && !diffBase) {
    console.error("usage: check-hygiene.ts [--diff <base>] [--json]");
    process.exit(2);
  }
  const root = resolve(import.meta.dir, "..");
  const { filesScanned, violations } = scanRepository(root, { diffBase });
  if (args.includes("--json")) {
    console.log(JSON.stringify({ filesScanned, violations }, null, 2));
  } else {
    for (const v of violations)
      console.error(`${v.file}:${String(v.line)} [${v.rule}] ${v.detail}`);
  }
  if (filesScanned === 0) {
    console.error("hygiene: no files scanned; refusing to pass vacuously");
    process.exit(1);
  }
  if (violations.length > 0) {
    console.error(
      `hygiene: ${String(violations.length)} violation(s) across ${String(filesScanned)} files`,
    );
    process.exit(1);
  }
  console.log(
    `hygiene: OK (${String(filesScanned)} files${diffBase ? ` changed since ${diffBase}` : ""})`,
  );
}
