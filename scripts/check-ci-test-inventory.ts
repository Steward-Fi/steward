import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

const WORKFLOWS = [".github/workflows/pr.yml", ".github/workflows/ci.yml"] as const;
const NON_WORKSPACE_MATRIX_ENTRIES = ["scripts/__tests__"] as const;
const WALLET_CONTRACT = "web/e2e/wallets/wallet-e2e-contract.test.ts";
const WALLET_CONTRACT_COMMAND = "bun test --isolate src e2e/wallets/wallet-e2e-contract.test.ts";
const CHROMIUM_INSTALL_COMMAND = "bun run playwright install --with-deps chromium";
const CHROMIUM_LAUNCH_ASSERTION =
  "bun -e 'import { chromium } from \"@playwright/test\"; const browser = await chromium.launch(); await browser.close();'";
const WALLET_SPECS = [
  "web/e2e/wallets/metamask-siwe.spec.ts",
  "web/e2e/wallets/phantom-siws.spec.ts",
] as const;
const PACKAGE_TEST_FILE_PATTERNS = [
  "src/**/*.test.ts",
  "src/**/*.spec.ts",
  "src/**/*.test.tsx",
  "src/**/*.spec.tsx",
] as const;
const CROSS_LANGUAGE_TEST_FILE_PATTERNS = [
  "**/*_test.go",
  "src/test/**/*.{java,kt,kts,scala}",
  "tests/**/*.{c,cc,cpp,cs,fs,fsx,go,py,rs,swift}",
  "test/**/*_test.{dart,go,rb}",
  "Tests/**/*.{cs,fs,fsx,swift}",
] as const;

// These suites need infrastructure or a non-Bun toolchain that the generic
// unit matrix does not provide. Keep the mapping explicit so an omitted suite
// cannot be disguised as a comment-only exception.
const DEDICATED_JOBS = {
  "packages/agent-trader": "unit-agent-trader",
  "packages/android": "unit-android",
  "packages/api": "integration",
  "packages/csharp": "unit-csharp",
  "packages/eliza-plugin": "unit-eliza-plugin",
  "packages/flutter": "unit-flutter",
  "packages/go": "unit-go",
  "packages/java": "unit-java",
  "packages/python": "unit-python",
  "packages/redis": "unit-redis",
  "packages/ruby": "unit-ruby",
  "packages/rust": "unit-rust",
  "packages/signer-frost": "unit-signer-frost",
  "packages/swift": "unit-swift",
  web: "unit-web",
} as const;

// Real-Postgres race and row-lock proofs only prove anything when a real
// database is present, and most of them skip cleanly without one. Each proof is
// therefore pinned to a dedicated integration step in both workflows. Files
// named `*real-pg.test.ts` are discovered automatically and must be registered
// in exactly one bucket below, and every step using the shared race env anchor
// must run only registered proofs, so additions fail until they are classified.
export interface RealPgProofRegistry {
  /** Proofs whose step uses the race env anchor and a pass-count/no-skip guard. */
  guarded: readonly string[];
  /** Proofs with a dedicated step that does not yet assert pass/skip counts. */
  unguarded: Readonly<Record<string, string>>;
  /** Marker-named tests that no workflow runs against real Postgres yet. */
  outsideCi: Readonly<Record<string, string>>;
}

const ROTATION_FILE = "packages/vault/src/__tests__/rotate-master-password.real-pg.test.ts";
const ROTATION_ENV =
  'STEWARD_ROTATION_REAL_PG_URL="${DATABASE_URL:+${DATABASE_URL%/*}/steward_rotation}" ';

const ROTATION_SETUP = "Prepare isolated master password rotation database";
const ROTATION_SETUP_RUN = [
  `bun -e 'const db = new Bun.SQL(process.env.DATABASE_URL); await db.unsafe("CREATE DATABASE steward_rotation"); await db.close()'`,
  'DATABASE_URL="${DATABASE_URL%/*}/steward_rotation" bun packages/db/src/migrate.ts',
].join("\n");

export const REAL_PG_PROOFS: RealPgProofRegistry = {
  guarded: [
    "packages/api/src/__tests__/audit-hmac-kid.real-pg.test.ts",
    "packages/api/src/__tests__/delegation-chains-race.real-pg.test.ts",
    "packages/api/src/__tests__/users-insert-app-role.real-pg.test.ts",
    "packages/api/src/__tests__/discovery-cors.real-pg.test.ts",
    "packages/api/src/__tests__/protected-agent-deletion-guard.real-pg.test.ts",
    "packages/api/src/__tests__/protected-agent-lock-order.real-pg.test.ts",
    "packages/api/src/__tests__/protected-agent-quorum-claim.real-pg.test.ts",
    "packages/api/src/__tests__/rls-bootstrap-rerun.real-pg.test.ts",
    "packages/api/src/__tests__/safe-signature-promotion-race.real-pg.test.ts",
    "packages/api/src/__tests__/spend-attempt-deletion.real-pg.test.ts",
    "packages/api/src/__tests__/webhook-audit-atomicity-postgres.integration.test.ts",
    "packages/auth/src/__tests__/email-publish.real-pg.test.ts",
    "packages/auth/src/__tests__/store-backends-compare-delete.real-pg.test.ts",
    "packages/auth/src/__tests__/store-backends-increment.real-pg.test.ts",
    "packages/db/src/__tests__/migration-after-0118-upgrade-postgres.test.ts",
    "packages/db/src/__tests__/spend-attempt.real-pg.test.ts",
    "packages/db/src/__tests__/tenant-rls-operator-postgres.test.ts",
    "packages/plugin-trading/src/__tests__/operator-deposit-wallet-race.real-pg.test.ts",
    "packages/plugin-trading/src/__tests__/operator-transfer-real-pg.test.ts",
    "packages/plugin-trading/src/__tests__/trade-polymarket-loser.real-pg.test.ts",
    "packages/plugin-trading/src/__tests__/trade-reconcile-cas.real-pg.test.ts",
    "packages/vault/src/__tests__/custody-transition-race.real-pg.test.ts",
    "packages/vault/src/__tests__/legacy-nonce.real-pg.test.ts",
    ROTATION_FILE,
    "packages/vault/src/__tests__/transaction-id-race.real-pg.test.ts",
    "packages/webhooks/src/__tests__/persistent-queue-real-pg.test.ts",
    "scripts/__tests__/operator-db-guard.real-pg.test.ts",
  ],
  // Empty today. Kept so a new proof can land with a dedicated step before its
  // pass count is pinned, without weakening the guarded bucket.
  unguarded: {},
  // Empty today. Future proofs outside CI must still document why they are excluded.
  outsideCi: {},
};

const REAL_PG_PROOF_JOB = "integration";
const REAL_PG_MARKER_GLOB = "packages/*/src/**/*real-pg.test.ts";
const RACE_ENV_ANCHOR = "race_postgres_env";

function hasMatchingFiles(
  rootDir: string,
  directory: string,
  patterns: readonly string[],
): boolean {
  return patterns.some(
    (pattern) =>
      new Bun.Glob(pattern).scanSync({ cwd: resolve(rootDir, directory) }).next().value !==
      undefined,
  );
}

export function repositoryTestTargets(rootDir: string): string[] {
  const rootPackage = JSON.parse(readFileSync(resolve(rootDir, "package.json"), "utf8")) as {
    workspaces?: string[];
  };
  if (!Array.isArray(rootPackage.workspaces)) {
    throw new Error("root package.json must declare a workspaces array");
  }

  const packageJsonPaths = new Set<string>();
  for (const workspace of rootPackage.workspaces) {
    const manifestPattern = workspace.endsWith("package.json")
      ? workspace
      : `${workspace}/package.json`;
    for (const manifest of new Bun.Glob(manifestPattern).scanSync({ cwd: rootDir })) {
      packageJsonPaths.add(manifest);
    }
  }

  const targets = [...packageJsonPaths]
    .map((manifest) => dirname(manifest))
    .filter((directory) => hasMatchingFiles(rootDir, directory, PACKAGE_TEST_FILE_PATTERNS));

  // Native SDKs do not necessarily have package.json manifests and therefore
  // cannot be discovered through the JavaScript workspace list. Scan every
  // immediate packages/* directory for conventional cross-language test
  // layouts so a newly added SDK fails closed until CI gives it a real job.
  const packagesDir = resolve(rootDir, "packages");
  for (const entry of readdirSync(packagesDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const directory = `packages/${entry.name}`;
    if (hasMatchingFiles(rootDir, directory, CROSS_LANGUAGE_TEST_FILE_PATTERNS)) {
      targets.push(directory);
    }
  }

  return [...new Set(targets)].sort();
}

export function extractUnitMatrix(workflow: string): string[] {
  const lines = workflow.split(/\r?\n/);
  const unitStart = lines.indexOf("  unit:");
  if (unitStart < 0) throw new Error("workflow is missing the unit job");
  const unitEnd = lines.findIndex((line, index) => index > unitStart && /^ {2}[\w-]+:$/.test(line));
  const unitLines = lines.slice(unitStart, unitEnd < 0 ? undefined : unitEnd);
  const packageStart = unitLines.indexOf("        package:");
  if (packageStart < 0) throw new Error("unit job is missing strategy.matrix.package");

  const packages: string[] = [];
  for (const line of unitLines.slice(packageStart + 1)) {
    const match = line.match(/^ {10}- (\S+)$/);
    if (match) {
      packages.push(match[1]);
      continue;
    }
    if (/^ {8}\S/.test(line)) break;
  }
  return packages;
}

export function extractJob(workflow: string, jobName: string): string {
  const lines = workflow.split(/\r?\n/);
  const start = lines.indexOf(`  ${jobName}:`);
  if (start < 0) throw new Error(`workflow is missing dedicated job ${jobName}`);
  const end = lines.findIndex((line, index) => index > start && /^ {2}[\w-]+:$/.test(line));
  return lines.slice(start, end < 0 ? undefined : end).join("\n");
}

interface WorkflowStep {
  workingDirectory?: string;
  run?: string;
  inlineRun?: boolean;
}

function extractRunSteps(job: string): WorkflowStep[] {
  const lines = job.split(/\r?\n/);
  const steps: WorkflowStep[] = [];
  let current: WorkflowStep | undefined;

  const finishStep = () => {
    if (current) steps.push(current);
    current = undefined;
  };

  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (/^ {6}- /.test(line)) {
      finishStep();
      current = {};
      continue;
    }
    if (!current) continue;

    const workingDirectory = line.match(/^ {8}working-directory:\s*["']?([^"'\s]+)["']?\s*$/);
    if (workingDirectory) {
      current.workingDirectory = workingDirectory[1];
      continue;
    }

    if (/^ {8}run:\s*[|>][-+]?\s*$/.test(line)) {
      const command: string[] = [];
      while (index + 1 < lines.length && /^(?: {10,}\S|\s*$)/.test(lines[index + 1])) {
        index += 1;
        command.push(lines[index].replace(/^ {10}/, ""));
      }
      current.run = command.join("\n");
      current.inlineRun = false;
      continue;
    }

    const inlineRun = line.match(/^ {8}run:\s*(.+)$/);
    if (inlineRun) {
      current.run = inlineRun[1].trim();
      current.inlineRun = true;
    }
  }
  finishStep();
  return steps;
}

export function jobExecutesPackageTests(job: string, packagePath: string): boolean {
  return extractRunSteps(job).some((step) => {
    // Only an inline scalar can be checked as one shell command without a
    // shell parser. Literal/folded blocks can hide apparent runner lines in a
    // heredoc, continuation, or folded argument, so fail closed for inventory
    // evidence. Dedicated jobs intentionally keep their runner command inline.
    if (!step.run || !step.inlineRun) {
      return false;
    }
    return step.run
      .split(/\r?\n/)
      .map((line) => line.trim())
      .some((line) => {
        const executableLine = stripUnquotedShellComment(line).trimEnd();
        const shellSyntax = executableLine
          .replace(/'(?:[^']*)'/g, "")
          .replace(/"(?:\\.|[^"\\])*"/g, "");
        // A command that masks its own failure or explicitly disables tests is
        // not CI evidence even if its spelling otherwise resembles a runner.
        if (
          /[;&|`]|\$\(|--no-run\b|-DskipTests\b|-Dmaven\.test\.skip(?:=true)?\b/.test(shellSyntax)
        ) {
          return false;
        }
        if (!isExecutableTestCommand(executableLine)) return false;
        // Bind the package reference to the same executable line. Merely
        // echoing a package name elsewhere in a multiline step cannot make an
        // unrelated test command satisfy this target.
        return step.workingDirectory === packagePath || executableLine.includes(packagePath);
      });
  });
}

function stripUnquotedShellComment(line: string): string {
  let quote: '"' | "'" | undefined;
  for (let index = 0; index < line.length; index += 1) {
    const char = line[index];
    if (quote === '"' && char === "\\") {
      index += 1;
      continue;
    }
    if (char === '"' || char === "'") {
      quote = quote === char ? undefined : quote === undefined ? char : quote;
      continue;
    }
    if (
      char === "#" &&
      quote === undefined &&
      (index === 0 || isShellWhitespace(line[index - 1]))
    ) {
      return line.slice(0, index);
    }
  }
  return line;
}

function isShellWhitespace(char: string | undefined): boolean {
  return char !== undefined && char.trim().length === 0;
}

function skipEnvironmentAssignments(line: string, initial: number): number {
  let cursor = initial;
  while (cursor < line.length) {
    const assignmentStart = cursor;
    const first = line.charCodeAt(cursor);
    if (!((first >= 0x41 && first <= 0x5a) || (first >= 0x61 && first <= 0x7a) || first === 0x5f))
      break;
    cursor += 1;
    while (cursor < line.length) {
      const code = line.charCodeAt(cursor);
      if (
        (code >= 0x41 && code <= 0x5a) ||
        (code >= 0x61 && code <= 0x7a) ||
        (code >= 0x30 && code <= 0x39) ||
        code === 0x5f
      ) {
        cursor += 1;
      } else {
        break;
      }
    }
    if (line[cursor] !== "=") return assignmentStart;
    cursor += 1;
    const quote = line[cursor] === '"' || line[cursor] === "'" ? line[cursor] : undefined;
    if (quote) {
      cursor += 1;
      while (cursor < line.length && line[cursor] !== quote) cursor += 1;
      if (line[cursor] !== quote) return assignmentStart;
      cursor += 1;
    } else {
      const valueStart = cursor;
      while (cursor < line.length && !isShellWhitespace(line[cursor])) cursor += 1;
      if (cursor === valueStart) return assignmentStart;
    }
    if (!isShellWhitespace(line[cursor])) return assignmentStart;
    while (isShellWhitespace(line[cursor])) cursor += 1;
  }
  return cursor;
}

function isWordCode(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x5f
  );
}

function startsWithWord(value: string, word: string): boolean {
  return (
    value.startsWith(word) &&
    (value.length === word.length || !isWordCode(value.charCodeAt(word.length)))
  );
}

function containsBoundedWord(value: string, word: string): boolean {
  let index = value.indexOf(word);
  while (index !== -1) {
    const before = index === 0 ? -1 : value.charCodeAt(index - 1);
    const afterIndex = index + word.length;
    const after = afterIndex === value.length ? -1 : value.charCodeAt(afterIndex);
    if ((before === -1 || !isWordCode(before)) && (after === -1 || !isWordCode(after))) return true;
    index = value.indexOf(word, index + 1);
  }
  return false;
}

function isExecutableTestCommand(line: string): boolean {
  let cursor = 0;
  if (line[cursor] === "(") cursor += 1;
  while (isShellWhitespace(line[cursor])) cursor += 1;
  cursor = skipEnvironmentAssignments(line, cursor);
  const command = line.slice(cursor);

  for (const runner of ["bun", "cargo", "flutter", "go", "mvn", "swift"]) {
    if (startsWithWord(command, runner)) {
      return containsBoundedWord(command, "test") || containsBoundedWord(command, "run-tests");
    }
  }
  if (startsWithWord(command, "dotnet")) {
    const remainder = command.slice("dotnet".length).trimStart();
    return startsWithWord(remainder, "run");
  }
  if (startsWithWord(command, "python") || startsWithWord(command, "python3")) {
    const tokens = command.split(/\s+/);
    return tokens[1] === "-m" && tokens[2] === "unittest";
  }
  if (startsWithWord(command, "ruby")) {
    const testPath = command.indexOf("test/");
    if (testPath === -1) return false;
    if (testPath > 0 && isWordCode(command.charCodeAt(testPath - 1))) return false;
    const tokenEnd = command.indexOf(" ", testPath);
    const pathToken = command.slice(testPath, tokenEnd === -1 ? undefined : tokenEnd);
    const suffix = pathToken.indexOf("_test.rb");
    if (suffix === -1) return false;
    const afterSuffix = suffix + "_test.rb".length;
    return afterSuffix === pathToken.length || !isWordCode(pathToken.charCodeAt(afterSuffix));
  }
  return false;
}

export function assertCompleteCoverage(
  testTargets: string[],
  matrix: string[],
  dedicatedPaths: string[],
): void {
  const declaredTargets = [...matrix, ...dedicatedPaths];
  const duplicates = declaredTargets.filter(
    (entry, index) => declaredTargets.indexOf(entry) !== index,
  );
  if (duplicates.length > 0) {
    throw new Error(`duplicate CI test inventory entries: ${[...new Set(duplicates)].join(", ")}`);
  }

  const covered = new Set(declaredTargets);
  const missing = testTargets.filter((path) => !covered.has(path));
  const stale = [...covered].filter((path) => !testTargets.includes(path));
  if (missing.length > 0)
    throw new Error(`test-bearing targets missing from CI: ${missing.join(", ")}`);
  if (stale.length > 0)
    throw new Error(`CI inventory contains non-test targets: ${stale.join(", ")}`);
}

export function assertWalletE2EInventory(rootDir: string): void {
  for (const path of [WALLET_CONTRACT, ...WALLET_SPECS]) {
    if (!existsSync(resolve(rootDir, path)))
      throw new Error(`wallet E2E inventory is missing ${path}`);
  }
  for (const workflowPath of WORKFLOWS) {
    const workflow = readFileSync(resolve(rootDir, workflowPath), "utf8");
    if (!workflow.includes(WALLET_CONTRACT_COMMAND)) {
      throw new Error(
        `${workflowPath} does not explicitly execute the isolated wallet E2E contract`,
      );
    }
    if (workflow.includes("bunx playwright")) {
      throw new Error(`${workflowPath} uses an unpinned Playwright CLI`);
    }
    if (!workflow.includes(`working-directory: web\n        run: ${CHROMIUM_INSTALL_COMMAND}`)) {
      throw new Error(`${workflowPath} does not install Chromium through the web workspace CLI`);
    }
    if (!workflow.includes(`working-directory: web\n        run: ${CHROMIUM_LAUNCH_ASSERTION}`)) {
      throw new Error(`${workflowPath} does not verify the workspace Chromium launch`);
    }
  }

  const walletWorkflowPath = ".github/workflows/wallet-e2e.yml";
  const walletWorkflow = readFileSync(resolve(rootDir, walletWorkflowPath), "utf8");
  for (const command of [
    "bun test e2e/wallets/wallet-e2e-contract.test.ts",
    "bun run test:e2e:wallets:list",
    "bun run test:e2e:wallets",
  ]) {
    if (!walletWorkflow.includes(command)) {
      throw new Error(`${walletWorkflowPath} does not explicitly execute ${command}`);
    }
  }
}

interface ParsedStep {
  [key: string]: unknown;
  run?: unknown;
  env?: Record<string, unknown>;
}

interface ParsedJob {
  [key: string]: unknown;
  steps?: ParsedStep[];
  defaults?: { run?: Record<string, unknown> };
}

interface ParsedWorkflow {
  defaults?: { run?: Record<string, unknown> };
  jobs?: Record<string, ParsedJob>;
}

interface PairedStep {
  job: string;
  index: number;
  /** Raw step block, used for anchor detection, scalar style and parity. */
  text: string;
  lines: string[];
  /** The decoded step mapping the runner receives. */
  parsed: ParsedStep;
  /** The decoded `run` string, or undefined for `uses:` steps. */
  run?: string;
  /** The step refers to the race env anchor or alias anywhere. */
  raceEnvMention: boolean;
  /** The step's `env` value is exactly the race env anchor or alias. */
  raceEnv: boolean;
}

const RACE_ENV_MENTION = new RegExp(`[&*]${RACE_ENV_ANCHOR}(?![\\w-])`);
const RACE_ENV_VALUE = new RegExp(
  `^(?: {6}- | {8})(?:env|"env"|'env'):\\s*[&*]${RACE_ENV_ANCHOR}\\s*(?:#.*)?$`,
);
const LITERAL_RUN_KEY = /^(?: {6}- | {8})run: \|\s*$/;
const POSTGRES_URL = /^postgres(?:ql)?:\/\//;
const GUARDED_STEP_KEYS = new Set(["name", "env", "run"]);
const UNGUARDED_STEP_KEYS = new Set(["name", "env", "run"]);
const FORBIDDEN_JOB_KEYS = ["if", "continue-on-error", "strategy"] as const;
const guardedTemplate = (file: string) =>
  [
    "set -eo pipefail",
    `NO_COLOR=1 ${file === ROTATION_FILE ? ROTATION_ENV : "[NODE_ENV=test ]"}bun test ./<file> 2>&1 | tee "$RUNNER_TEMP/<log>.log"`,
    "grep -Eq '^[[:space:]]*<N|[1-9][0-9]*> pass$' \"$RUNNER_TEMP/<log>.log\"",
    "! grep -Eq '^[[:space:]]*[1-9][0-9]* skip$' \"$RUNNER_TEMP/<log>.log\"",
  ].join("\n");

/**
 * A line refers to the race env anchor or alias only outside a comment. YAML
 * and shell share the "#" after whitespace comment rule, so the existing
 * unquoted-comment stripper covers both structural and run lines.
 */
function mentionsRaceEnv(line: string): boolean {
  return RACE_ENV_MENTION.test(stripUnquotedShellComment(line));
}

function rawStepBlocks(job: string): string[][] {
  const lines = job.split(/\r?\n/);
  const stepsStart = lines.findIndex((line) => /^ {4}steps:\s*(?:#.*)?$/.test(line));
  if (stepsStart < 0) return [];
  const blocks: string[][] = [];
  for (const line of lines.slice(stepsStart + 1)) {
    if (/^ {6}- /.test(line)) {
      blocks.push([line]);
    } else if (/^ {0,5}\S/.test(line)) {
      break;
    } else if (blocks.length > 0) {
      blocks[blocks.length - 1].push(line);
    } else if (/\S/.test(line) && !/^\s*#/.test(line)) {
      throw new Error(`unsupported steps layout: ${line.trim()}`);
    }
  }
  for (const block of blocks) {
    while (block.length > 0 && /^\s*(?:#.*)?$/.test(block[block.length - 1])) block.pop();
  }
  return blocks;
}

/**
 * Pairs every raw step block with the decoded step at the same index across
 * all jobs. A count mismatch means the raw scanner and the YAML decoder see a
 * different step list, so fail closed instead of guessing.
 */
function pairWorkflowSteps(workflowPath: string, source: string, parsed: ParsedWorkflow) {
  const paired: PairedStep[] = [];
  for (const [jobName, job] of Object.entries(parsed.jobs ?? {})) {
    const decoded = Array.isArray(job?.steps) ? job.steps : [];
    const raw = rawStepBlocks(extractJob(source, jobName));
    if (raw.length !== decoded.length) {
      throw new Error(
        `${workflowPath} job ${jobName} has ${raw.length} raw steps but ${decoded.length} decoded steps`,
      );
    }
    decoded.forEach((step, index) => {
      const lines = raw[index];
      paired.push({
        job: jobName,
        index,
        text: lines.join("\n"),
        lines,
        parsed: step ?? {},
        run: typeof step?.run === "string" ? step.run : undefined,
        raceEnvMention: lines.some(mentionsRaceEnv),
        raceEnv: lines.some((line) => RACE_ENV_VALUE.test(line)),
      });
    });
  }
  const mentions = source.split(/\r?\n/).filter(mentionsRaceEnv).length;
  const stepMentions = paired.reduce(
    (count, step) => count + step.lines.filter(mentionsRaceEnv).length,
    0,
  );
  if (mentions !== stepMentions) {
    throw new Error(`${workflowPath} uses ${RACE_ENV_ANCHOR} outside a job step`);
  }
  return paired;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function stepLabel(step: PairedStep): string {
  const name = typeof step.parsed.name === "string" ? step.parsed.name : `#${step.index + 1}`;
  return `job ${step.job} step "${name}"`;
}

function resolvesPostgresUrl(step: PairedStep): boolean {
  const databaseUrl = step.parsed.env?.DATABASE_URL;
  return typeof databaseUrl === "string" && POSTGRES_URL.test(databaseUrl);
}

function assertStepKeys(
  workflowPath: string,
  step: PairedStep,
  allowed: ReadonlySet<string>,
): void {
  const unexpected = Object.keys(step.parsed).filter((key) => !allowed.has(key));
  if (unexpected.length > 0) {
    throw new Error(
      `${workflowPath} ${stepLabel(step)} has unsupported keys (${unexpected.join(", ")}); a real-PG proof step may only set ${[...allowed].join(", ")}`,
    );
  }
}

/**
 * Validates the decoded `run` string of a guarded proof against the exact
 * four-command template. Returns the first rejected line, or undefined.
 */
function guardedRunRejection(step: PairedStep, file: string): string | undefined {
  if (!step.lines.some((line) => LITERAL_RUN_KEY.test(line))) {
    return "run must be a literal block scalar (`run: |`)";
  }
  const commands = (step.run ?? "").replace(/\n$/, "").split("\n");
  if (commands.length !== 4) return `expected 4 commands, found ${commands.length}`;
  if (commands[0] !== "set -eo pipefail") return commands[0];
  // Only rotation may set a suite-specific URL, and only to its isolated database.
  const env = file === ROTATION_FILE ? escapeRegExp(ROTATION_ENV) : "(?:NODE_ENV=test )?";
  const runner = commands[1].match(
    new RegExp(
      `^NO_COLOR=1 ${env}bun test \\./${escapeRegExp(file)} 2>&1 \\| tee "(\\$RUNNER_TEMP/[\\w.-]+\\.log)"$`,
    ),
  );
  if (!runner) return commands[1];
  const log = escapeRegExp(runner[1]);
  const passGuard = new RegExp(
    `^grep -Eq '\\^\\[\\[:space:\\]\\]\\*(?:[1-9][0-9]*|\\[1-9\\]\\[0-9\\]\\*) pass\\$' "${log}"$`,
  );
  if (!passGuard.test(commands[2])) return commands[2];
  const skipGuard = new RegExp(
    `^! grep -Eq '\\^\\[\\[:space:\\]\\]\\*\\[1-9\\]\\[0-9\\]\\* skip\\$' "${log}"$`,
  );
  if (!skipGuard.test(commands[3])) return commands[3];
  return undefined;
}

/**
 * Returns the registered files an unguarded command runs, or undefined if it
 * has any other token. The decoded run must be exactly one shell line (at most
 * one trailing newline) and is split only on ASCII space and tab, which is how
 * the shell separates words; any other whitespace stays inside a token.
 */
function unguardedCommandFiles(run: string | undefined, registered: ReadonlySet<string>) {
  const line = (run ?? "").replace(/\n$/, "");
  if (/[\r\n]/.test(line)) return undefined;
  const tokens = line.split(/[ \t]+/).filter((token) => token.length > 0);
  if (tokens.length < 3 || tokens[0] !== "bun" || tokens[1] !== "test") return undefined;
  const files: string[] = [];
  for (const token of tokens.slice(2)) {
    const file = token.startsWith("./") ? token.slice(2) : undefined;
    if (!file || !registered.has(file) || files.includes(file)) return undefined;
    files.push(file);
  }
  return files;
}

function assertNoDuplicates(label: string, entries: readonly string[]): void {
  const duplicates = entries.filter((entry, index) => entries.indexOf(entry) !== index);
  if (duplicates.length > 0) {
    throw new Error(`${label}: ${[...new Set(duplicates)].join(", ")}`);
  }
}

export function assertRealPgProofRegistry(
  rootDir: string,
  registry: RealPgProofRegistry = REAL_PG_PROOFS,
): void {
  assertNoDuplicates("real-PG guarded proof registered more than once", registry.guarded);
  for (const [bucket, reasons] of Object.entries({
    unguarded: registry.unguarded,
    outsideCi: registry.outsideCi,
  })) {
    for (const [file, reason] of Object.entries(reasons)) {
      if (typeof reason !== "string" || reason.trim().length === 0) {
        throw new Error(`real-PG ${bucket} entry ${file} needs a nonblank reason`);
      }
    }
  }
  const buckets = [
    ...registry.guarded,
    ...Object.keys(registry.unguarded),
    ...Object.keys(registry.outsideCi),
  ];
  assertNoDuplicates("real-PG proof registered more than once", buckets);
  for (const file of buckets) {
    if (file.trim() !== file || file.length === 0) {
      throw new Error(`real-PG proof registry has a malformed path: "${file}"`);
    }
    if (!existsSync(resolve(rootDir, file))) {
      throw new Error(`real-PG proof registry lists a missing file: ${file}`);
    }
  }
  const registered = new Set(buckets);
  for (const file of new Bun.Glob(REAL_PG_MARKER_GLOB).scanSync({ cwd: rootDir })) {
    if (!registered.has(file)) {
      throw new Error(`real-PG test ${file} is not registered in REAL_PG_PROOFS`);
    }
  }
}

export function assertRealPgProofInventory(
  rootDir: string,
  registry: RealPgProofRegistry = REAL_PG_PROOFS,
): void {
  assertRealPgProofRegistry(rootDir, registry);
  const guarded = new Set(registry.guarded);
  const unguarded = new Set(Object.keys(registry.unguarded));
  const outsideCi = Object.keys(registry.outsideCi);

  const stepsByWorkflow = new Map<string, Map<string, string>>();
  for (const workflowPath of WORKFLOWS) {
    const source = readFileSync(resolve(rootDir, workflowPath), "utf8");
    const parsed = Bun.YAML.parse(source) as ParsedWorkflow;
    const job = parsed.jobs?.[REAL_PG_PROOF_JOB];
    if (!job) throw new Error(`${workflowPath} is missing job ${REAL_PG_PROOF_JOB}`);
    for (const key of FORBIDDEN_JOB_KEYS) {
      if (key in job) {
        throw new Error(
          `${workflowPath} job ${REAL_PG_PROOF_JOB} sets ${key}; real-PG proofs must run unconditionally once`,
        );
      }
    }
    for (const [scope, defaults] of [
      ["workflow", parsed.defaults],
      [`job ${REAL_PG_PROOF_JOB}`, job.defaults],
    ] as const) {
      if (defaults?.run && "shell" in defaults.run) {
        throw new Error(`${workflowPath} ${scope} overrides defaults.run.shell`);
      }
    }

    const steps = pairWorkflowSteps(workflowPath, source, parsed);
    for (const step of steps) {
      if (step.raceEnvMention && step.job !== REAL_PG_PROOF_JOB) {
        throw new Error(
          `${workflowPath} ${stepLabel(step)} uses ${RACE_ENV_ANCHOR} outside job ${REAL_PG_PROOF_JOB}`,
        );
      }
    }
    const jobSteps = steps.filter((step) => step.job === REAL_PG_PROOF_JOB);

    // Reverse coverage: every anchor consumer must be a recognized proof step.
    for (const step of jobSteps) {
      if (!step.raceEnvMention) continue;
      const isGuarded = [...guarded].some((file) => step.run?.includes(file));
      const unguardedFiles = unguardedCommandFiles(step.run, unguarded);
      if (!isGuarded && !unguardedFiles) {
        throw new Error(
          `${workflowPath} has an unregistered ${RACE_ENV_ANCHOR} step: ${stepLabel(step)} runs ${JSON.stringify(step.run ?? "")}`,
        );
      }
    }

    for (const file of outsideCi) {
      // Any direct invocation is a dedicated owner, whatever env selects the
      // database (DATABASE_URL, a suite-specific URL, or an inline prefix).
      const direct = jobSteps.find((step) => step.run?.includes(file));
      if (direct) {
        throw new Error(
          `${workflowPath} ${stepLabel(direct)} directly runs outsideCi proof ${file}; reclassify it`,
        );
      }
    }

    const stepTexts = new Map<string, string>();
    for (const file of [...guarded, ...unguarded]) {
      const owners = jobSteps.filter((step) => step.run?.includes(file));
      if (owners.length !== 1) {
        throw new Error(
          `${workflowPath} job ${REAL_PG_PROOF_JOB} must run ${file} in exactly one step (found ${owners.length})`,
        );
      }
      const [owner] = owners;
      if (!resolvesPostgresUrl(owner)) {
        throw new Error(
          `${workflowPath} step for ${file} does not resolve a Postgres DATABASE_URL`,
        );
      }
      if (guarded.has(file)) {
        assertStepKeys(workflowPath, owner, GUARDED_STEP_KEYS);
        if (!owner.raceEnv) {
          throw new Error(
            `${workflowPath} step for ${file} does not use the ${RACE_ENV_ANCHOR} anchor`,
          );
        }
        if (file === ROTATION_FILE) {
          const setup = jobSteps[owner.index - 1];
          if (
            setup?.parsed.name !== ROTATION_SETUP ||
            setup.run?.replace(/\n$/, "") !== ROTATION_SETUP_RUN ||
            setup.parsed.env?.DATABASE_URL !== owner.parsed.env?.DATABASE_URL ||
            Object.keys(setup.parsed.env ?? {}).length !== 1
          ) {
            throw new Error(
              `${workflowPath} must run "${ROTATION_SETUP}" immediately before ${file}`,
            );
          }
          assertStepKeys(workflowPath, setup, GUARDED_STEP_KEYS);
        }
        const rejected = guardedRunRejection(owner, file);
        if (rejected !== undefined) {
          throw new Error(
            `${workflowPath} step for ${file} lacks its pass-count and no-skip guard; rejected: ${rejected}\nexpected the decoded run to be exactly:\n${guardedTemplate(file)}`,
          );
        }
      } else {
        assertStepKeys(workflowPath, owner, UNGUARDED_STEP_KEYS);
        if (!unguardedCommandFiles(owner.run, unguarded)?.includes(file)) {
          throw new Error(
            `${workflowPath} step for ${file} must be exactly \`bun test ./<registered file>...\`; found ${JSON.stringify(owner.run)}`,
          );
        }
      }
      stepTexts.set(file, owner.text);
    }
    stepsByWorkflow.set(workflowPath, stepTexts);
  }

  const [canonicalPath, ...otherPaths] = WORKFLOWS;
  const canonical = stepsByWorkflow.get(canonicalPath);
  for (const workflowPath of otherPaths) {
    for (const [file, text] of stepsByWorkflow.get(workflowPath) ?? []) {
      if (canonical?.get(file) !== text) {
        throw new Error(`${workflowPath} real-PG step for ${file} diverges from ${canonicalPath}`);
      }
    }
  }
}

// Package preloads mask incomplete mock.module() factories (see
// scripts/check-module-mocks.ts). The standalone re-run must stay a step in the
// lint job of both workflows, with identical name and command.
export const MODULE_MOCK_CHECK = {
  jobs: { ".github/workflows/ci.yml": "ci", ".github/workflows/pr.yml": "validate" },
  name: "Check module mocks without package preloads",
  run: "bun scripts/check-module-mocks.ts",
} as const;

export function assertModuleMockCheck(rootDir: string): void {
  for (const [workflowPath, jobName] of Object.entries(MODULE_MOCK_CHECK.jobs)) {
    const parsed = Bun.YAML.parse(readFileSync(resolve(rootDir, workflowPath), "utf8")) as {
      jobs?: Record<string, { steps?: Array<Record<string, unknown>> }>;
    };
    const steps = parsed.jobs?.[jobName]?.steps ?? [];
    const matches = steps.filter((step) => step.run === MODULE_MOCK_CHECK.run);
    const [step] = matches;
    if (
      matches.length !== 1 ||
      step.name !== MODULE_MOCK_CHECK.name ||
      Object.keys(step).some((key) => key !== "name" && key !== "run")
    ) {
      throw new Error(
        `${workflowPath} job ${jobName} must run "${MODULE_MOCK_CHECK.run}" exactly once as an unconditional step named "${MODULE_MOCK_CHECK.name}"`,
      );
    }
  }
}

export function checkCiTestInventory(rootDir = resolve(import.meta.dir, "..")): void {
  assertWalletE2EInventory(rootDir);
  assertRealPgProofInventory(rootDir);
  assertModuleMockCheck(rootDir);
  const testTargets = repositoryTestTargets(rootDir);
  const dedicatedPaths = Object.keys(DEDICATED_JOBS);
  let canonicalMatrix: string[] | undefined;

  for (const workflowPath of WORKFLOWS) {
    const workflow = readFileSync(resolve(rootDir, workflowPath), "utf8");
    const matrix = extractUnitMatrix(workflow);
    const workspaceMatrix = matrix.filter(
      (entry) =>
        !NON_WORKSPACE_MATRIX_ENTRIES.includes(
          entry as (typeof NON_WORKSPACE_MATRIX_ENTRIES)[number],
        ),
    );
    assertCompleteCoverage(testTargets, workspaceMatrix, dedicatedPaths);

    for (const nonWorkspaceEntry of NON_WORKSPACE_MATRIX_ENTRIES) {
      if (!matrix.includes(nonWorkspaceEntry)) {
        throw new Error(`${workflowPath} unit matrix is missing ${nonWorkspaceEntry}`);
      }
    }

    for (const [packagePath, jobName] of Object.entries(DEDICATED_JOBS)) {
      const job = extractJob(workflow, jobName);
      if (!jobExecutesPackageTests(job, packagePath)) {
        throw new Error(
          `${workflowPath} job ${jobName} does not visibly execute the ${packagePath} test suite`,
        );
      }
    }

    if (canonicalMatrix && JSON.stringify(matrix) !== JSON.stringify(canonicalMatrix)) {
      throw new Error(`${workflowPath} unit matrix diverges from ${WORKFLOWS[0]}`);
    }
    canonicalMatrix = matrix;
  }

  console.log(
    `CI test inventory covers all ${testTargets.length} test-bearing targets and ${REAL_PG_PROOFS.guarded.length + Object.keys(REAL_PG_PROOFS.unguarded).length} real-PG proofs`,
  );
}

if (import.meta.main) checkCiTestInventory();
