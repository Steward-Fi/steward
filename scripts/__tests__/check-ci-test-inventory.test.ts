import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, sep } from "node:path";
import {
  assertCompleteCoverage,
  assertModuleMockCheck,
  assertRealPgProofInventory,
  assertRealPgProofRegistry,
  assertWalletE2EInventory,
  checkCiTestInventory,
  extractJob,
  extractUnitMatrix,
  jobExecutesPackageTests,
  MODULE_MOCK_CHECK,
  REAL_PG_PROOFS,
  type RealPgProofRegistry,
  repositoryTestTargets,
} from "../check-ci-test-inventory";

const PM_FILE = "packages/plugin-trading/src/__tests__/trade-polymarket-loser.real-pg.test.ts";
const CAS_FILE = "packages/plugin-trading/src/__tests__/trade-reconcile-cas.real-pg.test.ts";
const PM_STEP_HEADER = "      - name: Polymarket reconcile CAS and venue lease (real Postgres)";
const CAS_STEP_HEADER = "      - name: Trade reconciliation CAS and venue lease (real Postgres)";
const CAS_SKIP_GUARD =
  "          ! grep -Eq '^[[:space:]]*[1-9][0-9]* skip$' \"$RUNNER_TEMP/trade-cas.log\"\n";
const CAS_PASS_GUARD = "          grep -Eq '^[[:space:]]*7 pass$' \"$RUNNER_TEMP/trade-cas.log\"\n";
const CAS_RUNNER = `NO_COLOR=1 NODE_ENV=test bun test ./${CAS_FILE} 2>&1 | tee "$RUNNER_TEMP/trade-cas.log"`;
const CAS_RUNNER_LINE = `          ${CAS_RUNNER}`;
const CAS_ENV = "        env: *race_postgres_env";
const DELEGATION_STEP_HEADER = "      - name: Delegation chain race proof (real Postgres)";
const TXID_FILE = "packages/vault/src/__tests__/transaction-id-race.real-pg.test.ts";
const TXID_STEP_HEADER = "      - name: Vault transaction id race proof (real Postgres)";
const UNGUARDED_RUN = `        run: bun test ./${TXID_FILE}`;
const UNGUARDED_STEP_LABEL = `job integration step "Vault transaction id race proof (real Postgres)"`;
const LITERAL_PG_ENV =
  '        env:\n          DATABASE_URL: "postgres://steward:steward_ci@localhost:5432/steward_test"';
const DEPOSIT_FILE =
  "packages/plugin-trading/src/__tests__/operator-deposit-wallet-race.real-pg.test.ts";
const ROTATION_FILE = "packages/vault/src/__tests__/rotate-master-password.real-pg.test.ts";
const UNREGISTERED_FILE = "packages/api/src/__tests__/new-lock.integration.test.ts";
const INTEGRATION_HEADER = "  integration:\n    name: Integration Tests (Postgres)";
const REDIS_REVOCATION_STEP =
  "      - name: Verify Redis revocation monotonicity, durability and outage handling";

function removeStep(workflow: string, header: string): string {
  const start = workflow.indexOf(header);
  expect(start).toBeGreaterThan(-1);
  const end = workflow.indexOf("\n      - ", start + header.length);
  return workflow.slice(0, start) + workflow.slice(end + 1);
}

function replaceOnce(workflow: string, from: string, to: string): string {
  expect(workflow.split(from).length - 1).toBe(1);
  return workflow.replace(from, () => to);
}

function stepText(workflow: string, header: string): string {
  const start = workflow.indexOf(header);
  const end = workflow.indexOf("\n      - ", start + header.length);
  return workflow.slice(start, end + 1);
}

// Every dedicated proof is guarded today, so the unguarded bucket is exercised with
// a synthetic registry that demotes one proof to a plain `bun test` step.
const SYNTHETIC_UNGUARDED: RealPgProofRegistry = {
  ...REAL_PG_PROOFS,
  guarded: REAL_PG_PROOFS.guarded.filter((file) => file !== TXID_FILE),
  unguarded: { [TXID_FILE]: "synthetic unguarded fixture" },
};

/** Rewrites the transaction-id proof as an unguarded step with the given env. */
function asUnguarded(workflow: string, env: string = CAS_ENV): string {
  return replaceOnce(
    workflow,
    stepText(workflow, TXID_STEP_HEADER),
    `${TXID_STEP_HEADER}\n${UNGUARDED_RUN}\n${env}\n\n`,
  );
}

/** Copies the real workflows and touches every registered proof file. */
function withRealPgFixture(run: (root: string, write: WorkflowWriter) => void): void {
  const root = mkdtempSync(join(tmpdir(), "steward-real-pg-ci-inventory-"));
  try {
    mkdirSync(join(root, ".github/workflows"), { recursive: true });
    for (const workflow of ["ci.yml", "pr.yml"]) {
      writeFileSync(
        join(root, ".github/workflows", workflow),
        readFileSync(`.github/workflows/${workflow}`, "utf8"),
      );
    }
    for (const file of [
      ...REAL_PG_PROOFS.guarded,
      ...Object.keys(REAL_PG_PROOFS.unguarded),
      ...Object.keys(REAL_PG_PROOFS.outsideCi),
    ]) {
      mkdirSync(join(root, file, ".."), { recursive: true });
      writeFileSync(join(root, file), "");
    }
    run(root, (workflow, mutate) => {
      const path = join(root, ".github/workflows", workflow);
      writeFileSync(path, mutate(readFileSync(path, "utf8")));
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

type WorkflowWriter = (workflow: "ci.yml" | "pr.yml", mutate: (source: string) => string) => void;

function bothWorkflows(write: WorkflowWriter, mutate: (source: string) => string): void {
  write("pr.yml", mutate);
  write("ci.yml", mutate);
}

/**
 * Applies one mutation to both workflows together so the parity check cannot
 * mask a missing semantic check, then requires the specific diagnostic.
 */
function expectBothRejected(
  mutate: (source: string) => string,
  message: string | RegExp,
  registry: RealPgProofRegistry = REAL_PG_PROOFS,
): void {
  withRealPgFixture((root, write) => {
    bothWorkflows(write, mutate);
    expect(() => assertRealPgProofInventory(root, registry)).toThrow(message);
  });
}

/** Same as expectBothRejected, on top of the synthetic unguarded step. */
function expectUnguardedRejected(
  mutate: (source: string) => string,
  message: string | RegExp,
  env: string = CAS_ENV,
): void {
  expectBothRejected((source) => mutate(asUnguarded(source, env)), message, SYNTHETIC_UNGUARDED);
}

describe("CI test inventory", () => {
  test("the scripts runner lists exactly the files Bun discovers", () => {
    const listed = Bun.spawnSync(["bash", "scripts/test-scripts-ci.sh", "--list"], {
      cwd: join(import.meta.dir, "../.."),
      timeout: 5000,
      killSignal: "SIGKILL",
    });
    expect(listed.exitCode).toBe(0);
    // https://bun.com/docs/test/discovery
    // Bun discovery skips dot-directories and node_modules at any depth.
    const discovered = readdirSync(import.meta.dir, { recursive: true, withFileTypes: true })
      .filter((entry) => entry.isFile() && /[._](test|spec)\.([cm]?[jt]s|[jt]sx)$/.test(entry.name))
      .map((entry) => relative(import.meta.dir, join(entry.parentPath, entry.name)))
      .filter((path) =>
        path
          .split(sep)
          .slice(0, -1)
          .every((segment) => !segment.startsWith(".") && segment !== "node_modules"),
      )
      .map((path) => `./scripts/__tests__/${path}`);
    expect(listed.stdout.toString().split("\0").filter(Boolean).sort()).toEqual(discovered.sort());
  });

  test("the repository workflows cover every test-bearing workspace package", () => {
    expect(() => checkCiTestInventory()).not.toThrow();
  });

  test("both workflows run the module mock check once, unconditionally, in the lint job", () => {
    expect(() => assertModuleMockCheck(".")).not.toThrow();
    const root = mkdtempSync(join(tmpdir(), "steward-module-mock-ci-inventory-"));
    const step = `      - name: ${MODULE_MOCK_CHECK.name}\n        run: ${MODULE_MOCK_CHECK.run}\n`;
    const workflow = (job: string, steps: string) =>
      `jobs:\n  ${job}:\n    steps:\n      - name: Typecheck\n        run: bun run typecheck\n${steps}`;
    const write = (ci: string, pr: string) => {
      writeFileSync(join(root, ".github/workflows/ci.yml"), workflow("ci", ci));
      writeFileSync(join(root, ".github/workflows/pr.yml"), workflow("validate", pr));
    };
    try {
      mkdirSync(join(root, ".github/workflows"), { recursive: true });
      write(step, step);
      expect(() => assertModuleMockCheck(root)).not.toThrow();
      for (const [ci, pr, culprit] of [
        [step, "", "pr.yml"],
        ["", step, "ci.yml"],
        [step + step, step, "ci.yml"],
        [step, step.replace(MODULE_MOCK_CHECK.name, "Renamed"), "pr.yml"],
        [`${step}        if: false\n`, step, "ci.yml"],
        [`${step}        continue-on-error: true\n`, step, "ci.yml"],
        [step, step.replace("check-module-mocks.ts", "check-module-mocks.ts || true"), "pr.yml"],
      ] as const) {
        write(ci, pr);
        expect(() => assertModuleMockCheck(root)).toThrow(culprit);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("PR and push validation check generated OpenAPI artifacts", () => {
    for (const [workflow, job] of Object.entries({ pr: "validate", ci: "ci" })) {
      const source = readFileSync(`.github/workflows/${workflow}.yml`, "utf8");
      const { jobs } = Bun.YAML.parse(source) as { jobs: Record<string, { steps: unknown[] }> };
      expect(jobs[job].steps).toContainEqual(
        expect.objectContaining({
          "working-directory": "packages/api",
          run: "bun run openapi:check",
        }),
      );
    }
  });

  test("direct Bun test-file commands use explicit relative paths", () => {
    for (const workflow of [".github/workflows/ci.yml", ".github/workflows/pr.yml"]) {
      const source = readFileSync(workflow, "utf8");
      expect(
        source.match(/\bbun test packages\/[^\s]+\.(?:test|spec)\.[cm]?[jt]sx?/g) ?? [],
      ).toEqual([]);
    }
  });

  test("wallet E2E inventory requires its contract, both specs, and explicit workflow execution", () => {
    const root = mkdtempSync(join(tmpdir(), "steward-wallet-ci-inventory-"));
    try {
      for (const directory of [".github/workflows", "web/e2e/wallets"]) {
        mkdirSync(join(root, directory), { recursive: true });
      }
      for (const workflow of ["pr.yml", "ci.yml"]) {
        writeFileSync(
          join(root, ".github/workflows", workflow),
          [
            "run: bun test --isolate src e2e/wallets/wallet-e2e-contract.test.ts",
            "working-directory: web",
            "        run: bun run playwright install --with-deps chromium",
            "working-directory: web",
            "        run: bun -e 'import { chromium } from \"@playwright/test\"; const browser = await chromium.launch(); await browser.close();'",
          ].join("\n"),
        );
      }
      writeFileSync(
        join(root, ".github/workflows/wallet-e2e.yml"),
        [
          "run: bun test e2e/wallets/wallet-e2e-contract.test.ts",
          "run: bun run test:e2e:wallets:list",
          "run: bun run test:e2e:wallets",
        ].join("\n"),
      );
      for (const path of [
        "wallet-e2e-contract.test.ts",
        "metamask-siwe.spec.ts",
        "phantom-siws.spec.ts",
      ]) {
        writeFileSync(join(root, "web/e2e/wallets", path), "");
      }
      expect(() => assertWalletE2EInventory(root)).not.toThrow();
      writeFileSync(
        join(root, ".github/workflows", "pr.yml"),
        "run: bun test src e2e/wallets/wallet-e2e-contract.test.ts\n",
      );
      expect(() => assertWalletE2EInventory(root)).toThrow(
        ".github/workflows/pr.yml does not explicitly execute the isolated wallet E2E contract",
      );
      writeFileSync(
        join(root, ".github/workflows", "pr.yml"),
        [
          "run: bun test --isolate src e2e/wallets/wallet-e2e-contract.test.ts",
          "working-directory: web",
          "        run: bun run playwright install --with-deps chromium",
          "working-directory: web",
          "        run: bun -e 'import { chromium } from \"@playwright/test\"; const browser = await chromium.launch(); await browser.close();'",
        ].join("\n"),
      );
      const ciWorkflowPath = join(root, ".github/workflows", "ci.yml");
      const validCiWorkflow = readFileSync(ciWorkflowPath, "utf8");
      writeFileSync(
        ciWorkflowPath,
        validCiWorkflow.replace(
          "bun run playwright install --with-deps chromium",
          "bunx playwright install --with-deps chromium",
        ),
      );
      expect(() => assertWalletE2EInventory(root)).toThrow(
        ".github/workflows/ci.yml uses an unpinned Playwright CLI",
      );
      writeFileSync(
        ciWorkflowPath,
        validCiWorkflow.replace("const browser = await chromium.launch()", "const browser = null"),
      );
      expect(() => assertWalletE2EInventory(root)).toThrow(
        ".github/workflows/ci.yml does not verify the workspace Chromium launch",
      );
      writeFileSync(ciWorkflowPath, validCiWorkflow);
      rmSync(join(root, "web/e2e/wallets/phantom-siws.spec.ts"));
      expect(() => assertWalletE2EInventory(root)).toThrow(
        "wallet E2E inventory is missing web/e2e/wallets/phantom-siws.spec.ts",
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("auth store Postgres proofs stay in the guarded bucket", () => {
    expect(REAL_PG_PROOFS.guarded).toEqual(
      expect.arrayContaining([
        "packages/auth/src/__tests__/email-publish.real-pg.test.ts",
        "packages/auth/src/__tests__/store-backends-compare-delete.real-pg.test.ts",
        "packages/auth/src/__tests__/store-backends-increment.real-pg.test.ts",
      ]),
    );
  });

  test("real-PG race proofs are pinned to guarded steps in both workflows", () => {
    expect(() => assertRealPgProofInventory(process.cwd())).not.toThrow();
    withRealPgFixture((root) => {
      expect(() => assertRealPgProofInventory(root)).not.toThrow();
    });
  });

  test("real-PG inventory fails when a proof step is removed from one or both workflows", () => {
    for (const workflow of ["ci.yml", "pr.yml"] as const) {
      withRealPgFixture((root, write) => {
        write(workflow, (source) => removeStep(source, PM_STEP_HEADER));
        expect(() => assertRealPgProofInventory(root)).toThrow(
          `.github/workflows/${workflow} job integration must run ${PM_FILE} in exactly one step (found 0)`,
        );
      });
    }
    expectBothRejected((source) => removeStep(source, PM_STEP_HEADER), `(found 0)`);
  });

  test("real-PG inventory fails when the no-skip or pass guard is removed", () => {
    for (const guard of [CAS_SKIP_GUARD, CAS_PASS_GUARD]) {
      expectBothRejected(
        (source) => replaceOnce(source, guard, ""),
        `.github/workflows/pr.yml step for ${CAS_FILE} lacks its pass-count and no-skip guard; rejected: expected 4 commands, found 3`,
      );
    }
  });

  test("real-PG guard errors name the rejected line and the expected template", () => {
    withRealPgFixture((root, write) => {
      bothWorkflows(write, (source) => replaceOnce(source, CAS_RUNNER, `${CAS_RUNNER} || true`));
      let message = "";
      try {
        assertRealPgProofInventory(root);
      } catch (error) {
        message = (error as Error).message;
      }
      expect(message).toContain(`rejected: ${CAS_RUNNER} || true`);
      expect(message).toContain("expected the decoded run to be exactly:\nset -eo pipefail\n");
      expect(message).toContain("! grep -Eq '^[[:space:]]*[1-9][0-9]* skip$'");
    });
  });

  test("real-PG inventory rejects guards that fail open or bind to another log", () => {
    for (const [from, to] of [
      [CAS_RUNNER, `${CAS_RUNNER} || true`],
      [CAS_RUNNER, CAS_RUNNER.replace("trade-cas.log", "other.log")],
      [`set -eo pipefail\n${CAS_RUNNER_LINE}`, `set -e\n${CAS_RUNNER_LINE}`],
      [CAS_PASS_GUARD, CAS_PASS_GUARD.replace("7 pass", "0 pass")],
      [CAS_RUNNER, CAS_RUNNER.replace("NODE_ENV=test", "DATABASE_URL=file://local")],
      [CAS_RUNNER, `DATABASE_URL=file://local ${CAS_RUNNER}`],
      [CAS_RUNNER, CAS_RUNNER.replace("NO_COLOR=1 ", "")],
    ]) {
      expectBothRejected(
        (source) => replaceOnce(source, from, to),
        `.github/workflows/pr.yml step for ${CAS_FILE} lacks its pass-count and no-skip guard`,
      );
    }
  });

  test("real-PG inventory requires a literal run block, not a folded or plain scalar", () => {
    for (const style of [">-", ">", "|-", ""]) {
      expectBothRejected(
        (source) =>
          replaceOnce(
            source,
            `${CAS_STEP_HEADER}\n${CAS_ENV}\n        run: |`,
            `${CAS_STEP_HEADER}\n${CAS_ENV}\n        run:${style ? ` ${style}` : ""}`,
          ),
        "rejected: run must be a literal block scalar (`run: |`)",
      );
    }
  });

  test("real-PG inventory checks step keys on the decoded step, wherever they are written", () => {
    expectBothRejected(
      (source) =>
        replaceOnce(
          source,
          CAS_STEP_HEADER,
          CAS_STEP_HEADER.replace("      - name:", "      - if: false\n        name:"),
        ),
      `.github/workflows/pr.yml job integration step "Trade reconciliation CAS and venue lease (real Postgres)" has unsupported keys (if)`,
    );
    expectBothRejected(
      (source) =>
        replaceOnce(
          source,
          `${CAS_STEP_HEADER}\n`,
          `${CAS_STEP_HEADER}\n        "continue-on-error": true\n`,
        ),
      "has unsupported keys (continue-on-error)",
    );
    expectBothRejected(
      (source) =>
        replaceOnce(
          source,
          `${CAS_STEP_HEADER}\n`,
          `${CAS_STEP_HEADER}\n        shell: bash -n {0}\n`,
        ),
      "has unsupported keys (shell)",
    );
    expectBothRejected(
      (source) =>
        replaceOnce(
          source,
          `${DELEGATION_STEP_HEADER}\n`,
          `${DELEGATION_STEP_HEADER}\n        if: false\n`,
        ),
      `step "Delegation chain race proof (real Postgres)" has unsupported keys (if)`,
    );
  });

  test("real-PG inventory pins unconditional single-run job semantics and the shell", () => {
    for (const [line, key] of [
      ["    if: false", "if"],
      ["    continue-on-error: true", "continue-on-error"],
      ["    strategy:\n      matrix:\n        shard: [1, 2]", "strategy"],
    ]) {
      expectBothRejected(
        (source) =>
          replaceOnce(source, `${INTEGRATION_HEADER}\n`, `${INTEGRATION_HEADER}\n${line}\n`),
        `.github/workflows/pr.yml job integration sets ${key}; real-PG proofs must run unconditionally once`,
      );
    }
    expectBothRejected(
      (source) =>
        replaceOnce(
          source,
          `${INTEGRATION_HEADER}\n`,
          `${INTEGRATION_HEADER}\n    defaults:\n      run:\n        shell: bash -n {0}\n`,
        ),
      ".github/workflows/pr.yml job integration overrides defaults.run.shell",
    );
    expectBothRejected(
      (source) => source.replace(/^jobs:$/m, "defaults:\n  run:\n    shell: bash -n {0}\n\njobs:"),
      ".github/workflows/pr.yml workflow overrides defaults.run.shell",
    );
  });

  test("real-PG inventory fails when the race env anchor is removed or resolves elsewhere", () => {
    expectBothRejected(
      (source) =>
        replaceOnce(
          source,
          `${CAS_STEP_HEADER}\n${CAS_ENV}\n`,
          `${CAS_STEP_HEADER}\n        env:\n          DATABASE_URL: "postgres://steward:steward_ci@localhost:5432/steward_test"\n`,
        ),
      `.github/workflows/pr.yml step for ${CAS_FILE} does not use the race_postgres_env anchor`,
    );
    expectBothRejected(
      (source) =>
        replaceOnce(
          source,
          `env: &race_postgres_env\n          DATABASE_URL: "postgres://`,
          `env: &race_postgres_env\n          DATABASE_URL: "file://`,
        ),
      "does not resolve a Postgres DATABASE_URL",
    );
  });

  test("the guarded step that defines the race env anchor is held to the same template", () => {
    const vaultLog = '"$RUNNER_TEMP/vault-custody-race.log"';
    const custodyFile = "packages/vault/src/__tests__/custody-transition-race.real-pg.test.ts";
    expectBothRejected(
      (source) =>
        replaceOnce(
          source,
          `          ! grep -Eq '^[[:space:]]*[1-9][0-9]* skip$' ${vaultLog}\n`,
          "",
        ),
      `.github/workflows/pr.yml step for ${custodyFile} lacks its pass-count and no-skip guard; rejected: expected 4 commands, found 3`,
    );
    expectBothRejected(
      (source) =>
        replaceOnce(
          source,
          `          grep -Eq '^[[:space:]]*7 pass$' ${vaultLog}\n`,
          `          grep -Eq '^[[:space:]]*0 pass$' ${vaultLog}\n`,
        ),
      `.github/workflows/pr.yml step for ${custodyFile} lacks its pass-count and no-skip guard`,
    );
    // The aliases still resolve when the definition moves, but the definer must stay guarded.
    expectBothRejected(
      (source) =>
        replaceOnce(
          source,
          `${DELEGATION_STEP_HEADER}\n${CAS_ENV}\n`,
          `${DELEGATION_STEP_HEADER}\n${CAS_ENV}\n        continue-on-error: true\n`,
        ),
      `.github/workflows/pr.yml job integration step "Delegation chain race proof (real Postgres)" has unsupported keys (continue-on-error)`,
    );
  });

  test("real-PG inventory finds every race env consumer, including commented and first-key aliases", () => {
    for (const envLine of [
      "        env: *race_postgres_env # shared",
      "        env: *race_postgres_env",
    ]) {
      expectBothRejected(
        (source) =>
          replaceOnce(
            source,
            PM_STEP_HEADER,
            [
              "      - name: New lock proof (real Postgres)",
              envLine,
              `        run: bun test ./${UNREGISTERED_FILE}`,
              "",
              PM_STEP_HEADER,
            ].join("\n"),
          ),
        `.github/workflows/pr.yml has an unregistered race_postgres_env step: job integration step "New lock proof (real Postgres)"`,
      );
    }
    expectBothRejected(
      (source) =>
        replaceOnce(
          source,
          PM_STEP_HEADER,
          [
            "      - env: *race_postgres_env",
            `        run: bun test ./${UNREGISTERED_FILE}`,
            "",
            PM_STEP_HEADER,
          ].join("\n"),
        ),
      `.github/workflows/pr.yml has an unregistered race_postgres_env step: job integration step "#`,
    );
    expectUnguardedRejected(
      (source) => replaceOnce(source, UNGUARDED_RUN, `${UNGUARDED_RUN} "./${UNREGISTERED_FILE}"`),
      `.github/workflows/pr.yml has an unregistered race_postgres_env step: ${UNGUARDED_STEP_LABEL}`,
    );
    expectBothRejected(
      (source) =>
        replaceOnce(
          source,
          `${REDIS_REVOCATION_STEP}\n`,
          `${REDIS_REVOCATION_STEP}\n        env: *race_postgres_env\n`,
        ),
      `.github/workflows/pr.yml job e2e-smoke step "Verify Redis revocation monotonicity, durability and outage handling" uses race_postgres_env outside job integration`,
    );
  });

  test("the synthetic unguarded fixture passes in both anchor and literal env forms", () => {
    for (const env of [CAS_ENV, LITERAL_PG_ENV]) {
      withRealPgFixture((root, write) => {
        bothWorkflows(write, (source) => asUnguarded(source, env));
        expect(() => assertRealPgProofInventory(root, SYNTHETIC_UNGUARDED)).not.toThrow();
        // The same step fails once its proof is registered as guarded.
        expect(() => assertRealPgProofInventory(root)).toThrow(
          `.github/workflows/pr.yml step for ${TXID_FILE}`,
        );
      });
    }
  });

  test("one unguarded command can own two registered proofs", () => {
    withRealPgFixture((root, write) => {
      bothWorkflows(write, (source) =>
        replaceOnce(
          asUnguarded(removeStep(source, PM_STEP_HEADER)),
          UNGUARDED_RUN,
          `${UNGUARDED_RUN} ./${PM_FILE}`,
        ),
      );
      expect(() =>
        assertRealPgProofInventory(root, {
          ...SYNTHETIC_UNGUARDED,
          guarded: SYNTHETIC_UNGUARDED.guarded.filter((file) => file !== PM_FILE),
          unguarded: { ...SYNTHETIC_UNGUARDED.unguarded, [PM_FILE]: "second fixture" },
        }),
      ).not.toThrow();
    });
  });

  test("rotation requires its isolated database setup immediately before the proof", () => {
    const setup = "Prepare isolated master password rotation database";
    const diagnostic = `must run "${setup}" immediately before ${ROTATION_FILE}`;
    expectBothRejected((source) => removeStep(source, `      - name: ${setup}`), diagnostic);
    expectBothRejected(
      (source) => replaceOnce(source, "CREATE DATABASE steward_rotation", "SELECT 1"),
      diagnostic,
    );
    const proof = "      - name: Master password rotation (real Postgres)";
    expectBothRejected(
      (source) => replaceOnce(source, proof, `      - run: echo intervening\n${proof}`),
      diagnostic,
    );
  });

  test("only the rotation proof can select the isolated rotation database", () => {
    const prefix =
      'STEWARD_ROTATION_REAL_PG_URL="${DATABASE_URL:+${DATABASE_URL%/*}/steward_rotation}" ';
    for (const replacement of ["", 'STEWARD_ROTATION_REAL_PG_URL="$DATABASE_URL" ']) {
      expectBothRejected(
        (source) => replaceOnce(source, prefix, replacement),
        `step for ${ROTATION_FILE} lacks its pass-count and no-skip guard`,
      );
    }
    expectBothRejected(
      (source) => replaceOnce(source, CAS_RUNNER, CAS_RUNNER.replace("NODE_ENV=test ", prefix)),
      `step for ${CAS_FILE} lacks its pass-count and no-skip guard`,
    );
  });

  test("real-PG unguarded steps must run only registered files against Postgres", () => {
    expectUnguardedRejected(
      (source) => replaceOnce(source, UNGUARDED_RUN, `${UNGUARDED_RUN} ./${UNREGISTERED_FILE}`),
      `.github/workflows/pr.yml step for ${TXID_FILE} must be exactly`,
      LITERAL_PG_ENV,
    );
    expectUnguardedRejected(
      (source) => replaceOnce(source, `${UNGUARDED_RUN}\n${LITERAL_PG_ENV}`, UNGUARDED_RUN),
      `.github/workflows/pr.yml step for ${TXID_FILE} does not resolve a Postgres DATABASE_URL`,
      LITERAL_PG_ENV,
    );
    expectUnguardedRejected(
      (source) => replaceOnce(source, UNGUARDED_RUN, `${UNGUARDED_RUN}\n        if: always()`),
      `.github/workflows/pr.yml ${UNGUARDED_STEP_LABEL} has unsupported keys (if)`,
      LITERAL_PG_ENV,
    );
  });

  test("real-PG unguarded commands are one shell line split only on ASCII space and tab", () => {
    const message = `.github/workflows/pr.yml step for ${TXID_FILE} must be exactly`;
    for (const run of [
      `        run: |\n          bun test\n          ./${TXID_FILE}`,
      `        run: bun test\u00a0./${TXID_FILE}`,
      `        run: bun test ./${TXID_FILE}\u00a0`,
    ]) {
      expectUnguardedRejected(
        (source) => replaceOnce(source, UNGUARDED_RUN, run),
        message,
        LITERAL_PG_ENV,
      );
    }
    // With the anchor, a non-command run is caught first by reverse coverage.
    expectUnguardedRejected(
      (source) =>
        replaceOnce(
          source,
          UNGUARDED_RUN,
          `        run: |\n          bun test\n          ./${TXID_FILE}`,
        ),
      `.github/workflows/pr.yml has an unregistered race_postgres_env step: ${UNGUARDED_STEP_LABEL}`,
    );
    // A literal block with exactly one line (one trailing newline) and tabs is still one command.
    withRealPgFixture((root, write) => {
      bothWorkflows(write, (source) =>
        replaceOnce(
          asUnguarded(source),
          UNGUARDED_RUN,
          `        run: |\n          bun test\t ./${TXID_FILE}`,
        ),
      );
      expect(() => assertRealPgProofInventory(root, SYNTHETIC_UNGUARDED)).not.toThrow();
    });
  });

  test("real-PG step pairing tolerates comments but stays fail-closed on unknown layouts", () => {
    withRealPgFixture((root, write) => {
      bothWorkflows(write, (source) =>
        source
          .replace(/^ {4}steps:$/m, "    steps: # checkout")
          .replace(
            PM_STEP_HEADER,
            `      - name: Echo\n        run: echo ok # *race_postgres_env\n\n${PM_STEP_HEADER}`,
          ),
      );
      expect(() => assertRealPgProofInventory(root)).not.toThrow();
    });
    expectBothRejected(
      (source) => source.replace(/^ {4}steps:$/m, '    "steps":'),
      /\.github\/workflows\/pr\.yml job \S+ has 0 raw steps but \d+ decoded steps/,
    );
  });

  test("real-PG outsideCi proofs fail once a workflow runs them directly against Postgres", () => {
    const registry: RealPgProofRegistry = {
      ...REAL_PG_PROOFS,
      guarded: REAL_PG_PROOFS.guarded.filter(
        (file) => file !== DEPOSIT_FILE && file !== ROTATION_FILE,
      ),
      outsideCi: {
        ...REAL_PG_PROOFS.outsideCi,
        [DEPOSIT_FILE]: "fixture",
        [ROTATION_FILE]: "fixture",
      },
    };
    function expectOutsideRejected(mutate: (source: string) => string, message: string) {
      expectBothRejected(
        (source) =>
          mutate(
            removeStep(
              removeStep(source, "      - name: Operator deposit wallet race (real Postgres)"),
              "      - name: Master password rotation (real Postgres)",
            ),
          ),
        message,
        registry,
      );
    }
    expectOutsideRejected(
      (source) =>
        replaceOnce(
          source,
          PM_STEP_HEADER,
          [
            "      - name: Operator deposit wallet race (real Postgres)",
            `        run: bun test ./${DEPOSIT_FILE}`,
            LITERAL_PG_ENV,
            "",
            PM_STEP_HEADER,
          ].join("\n"),
        ),
      `.github/workflows/pr.yml job integration step "Operator deposit wallet race (real Postgres)" directly runs outsideCi proof ${DEPOSIT_FILE}; reclassify it`,
    );
    expectOutsideRejected(
      (source) =>
        replaceOnce(
          source,
          PM_STEP_HEADER,
          [
            "      - name: Master password rotation (real Postgres)",
            `        run: bun test ./${ROTATION_FILE}`,
            "        env:",
            '          STEWARD_ROTATION_REAL_PG_URL: "postgres://localhost/test"',
            "",
            PM_STEP_HEADER,
          ].join("\n"),
        ),
      `.github/workflows/pr.yml job integration step "Master password rotation (real Postgres)" directly runs outsideCi proof ${ROTATION_FILE}; reclassify it`,
    );
    expectOutsideRejected(
      (source) =>
        replaceOnce(
          source,
          PM_STEP_HEADER,
          [
            "      - name: Operator deposit wallet race inline (real Postgres)",
            `        run: DATABASE_URL=postgres://localhost/test bun test ./${DEPOSIT_FILE}`,
            "",
            PM_STEP_HEADER,
          ].join("\n"),
        ),
      `.github/workflows/pr.yml job integration step "Operator deposit wallet race inline (real Postgres)" directly runs outsideCi proof ${DEPOSIT_FILE}; reclassify it`,
    );
  });

  test("real-PG inventory rejects unregistered marker files and missing registered files", () => {
    withRealPgFixture((root) => {
      const file = "packages/api/src/__tests__/new-row-lock.real-pg.test.ts";
      writeFileSync(join(root, file), "");
      expect(() => assertRealPgProofInventory(root)).toThrow(
        `real-PG test ${file} is not registered in REAL_PG_PROOFS`,
      );
    });
    withRealPgFixture((root) => {
      rmSync(join(root, PM_FILE));
      expect(() => assertRealPgProofInventory(root)).toThrow(
        `real-PG proof registry lists a missing file: ${PM_FILE}`,
      );
    });
  });

  test("real-PG registry rejects duplicates before deduplication and blank reasons", () => {
    withRealPgFixture((root) => {
      const base = REAL_PG_PROOFS;
      const check = (registry: RealPgProofRegistry) => () =>
        assertRealPgProofRegistry(root, registry);
      expect(check(base)).not.toThrow();
      expect(check({ ...base, guarded: [...base.guarded, base.guarded[0]] })).toThrow(
        `real-PG guarded proof registered more than once: ${base.guarded[0]}`,
      );
      expect(
        check({ ...base, unguarded: { ...base.unguarded, [base.guarded[0]]: "also listed" } }),
      ).toThrow(`real-PG proof registered more than once: ${base.guarded[0]}`);
      for (const reason of ["", "   "]) {
        expect(check({ ...SYNTHETIC_UNGUARDED, unguarded: { [TXID_FILE]: reason } })).toThrow(
          `real-PG unguarded entry ${TXID_FILE} needs a nonblank reason`,
        );
        expect(
          check({ ...base, outsideCi: { ...base.outsideCi, [DEPOSIT_FILE]: reason } }),
        ).toThrow(`real-PG outsideCi entry ${DEPOSIT_FILE} needs a nonblank reason`);
      }
      expect(check({ ...base, guarded: [...base.guarded, ` ${PM_FILE}`] })).toThrow(
        "real-PG proof registry has a malformed path",
      );
    });
  });

  test("real-PG inventory fails when the two workflows' proof steps drift apart", () => {
    withRealPgFixture((root, write) => {
      write("ci.yml", (source) => {
        const step = stepText(source, PM_STEP_HEADER);
        return replaceOnce(source, step, step.replaceAll("7 pass", "6 pass"));
      });
      expect(() => assertRealPgProofInventory(root)).toThrow(
        `.github/workflows/ci.yml real-PG step for ${PM_FILE} diverges from .github/workflows/pr.yml`,
      );
    });
    expectBothRejected((source) => {
      const step = stepText(source, PM_STEP_HEADER);
      return replaceOnce(source, step, step + step);
    }, `.github/workflows/pr.yml job integration must run ${PM_FILE} in exactly one step (found 2)`);
  });

  test("both scripts matrix jobs use the per-file watchdog", () => {
    for (const workflow of [".github/workflows/ci.yml", ".github/workflows/pr.yml"]) {
      const source = readFileSync(workflow, "utf8");
      expect(source).toContain(
        'elif [ "${{ matrix.package }}" = "scripts/__tests__" ]; then\n            bash scripts/test-scripts-ci.sh',
      );
    }
  });

  test("trade-session CI preserves the package's PGLite timeout", () => {
    for (const workflow of [".github/workflows/ci.yml", ".github/workflows/pr.yml"]) {
      const source = readFileSync(workflow, "utf8");
      expect(source).toContain("bun test --isolate --timeout 30000 packages/trade-sessions");
    }
  });

  test("a future unlisted test package fails closed", () => {
    expect(() =>
      assertCompleteCoverage(["packages/a", "packages/new"], ["packages/a"], []),
    ).toThrow("test-bearing targets missing from CI: packages/new");
  });

  test("discovers a non-JavaScript SDK without a package manifest", () => {
    const root = mkdtempSync(join(tmpdir(), "steward-ci-inventory-"));
    try {
      writeFileSync(join(root, "package.json"), JSON.stringify({ workspaces: [] }));
      mkdirSync(join(root, "packages", "native-sdk", "tests"), { recursive: true });
      writeFileSync(join(root, "packages", "native-sdk", "tests", "security.rs"), "#[test]\n");
      expect(repositoryTestTargets(root)).toEqual(["packages/native-sdk"]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("duplicate and stale declarations are rejected", () => {
    expect(() => assertCompleteCoverage(["packages/a"], ["packages/a", "packages/a"], [])).toThrow(
      "duplicate CI test inventory entries: packages/a",
    );
    expect(() => assertCompleteCoverage(["packages/a"], ["packages/a"], ["packages/a"])).toThrow(
      "duplicate CI test inventory entries: packages/a",
    );
    expect(() =>
      assertCompleteCoverage(["packages/a"], ["packages/a"], ["packages/removed"]),
    ).toThrow("CI inventory contains non-test targets: packages/removed");
  });

  test("workflow extraction is scoped to the unit and dedicated job blocks", () => {
    const workflow = [
      "jobs:",
      "  unit:",
      "    strategy:",
      "      matrix:",
      "        package:",
      "          - packages/a",
      "          - scripts/__tests__",
      "    steps: []",
      "  dedicated:",
      "    steps:",
      "      - run: bun test packages/b",
      "  later:",
      "    steps: []",
    ].join("\n");
    expect(extractUnitMatrix(workflow)).toEqual(["packages/a", "scripts/__tests__"]);
    expect(extractJob(workflow, "dedicated")).toContain("bun test packages/b");
    expect(extractJob(workflow, "dedicated")).not.toContain("later");
  });

  test("dedicated coverage requires an actual package test command", () => {
    const valid = [
      "  dedicated:",
      "    steps:",
      "      - name: Test package",
      "        working-directory: packages/a",
      "        run: bun run test",
    ].join("\n");
    const commentOnly = [
      "  dedicated:",
      "    # bun test packages/a",
      "    steps:",
      "      - name: packages/a bun test",
      "        run: bun run build",
    ].join("\n");
    const unrelated = [
      "  dedicated:",
      "    steps:",
      "      - name: Test another package",
      "        working-directory: packages/b",
      "        run: |",
      "          bun test packages/b",
      "          echo packages/a",
    ].join("\n");
    const echoed = ["  dedicated:", "    steps:", "      - run: echo bun test packages/a"].join(
      "\n",
    );
    const envPrefixed = [
      "  dedicated:",
      "    steps:",
      "      - name: Isolated package runner",
      "        run: TEST_JOBS=1 bun packages/a/scripts/run-tests-isolated.ts",
    ].join("\n");
    const unauditableBlock = [
      "  dedicated:",
      "    steps:",
      "      - name: Test package",
      "        working-directory: packages/a",
      "        run: |",
      "          bun run build",
      "          bun run test",
    ].join("\n");
    const heredocDecoy = [
      "  dedicated:",
      "    steps:",
      "      - name: Print instructions",
      "        run: |",
      "          cat <<'EOF'",
      "          bun test packages/a",
      "          EOF",
    ].join("\n");
    const maskedFailure = [
      "  dedicated:",
      "    steps:",
      "      - run: bun test packages/a || true",
    ].join("\n");
    const backgrounded = ["  dedicated:", "    steps:", "      - run: bun test packages/a &"].join(
      "\n",
    );
    const piped = [
      "  dedicated:",
      "    steps:",
      "      - run: bun test packages/a | tee test.log",
    ].join("\n");
    const skippedMaven = [
      "  dedicated:",
      "    steps:",
      "      - run: mvn -f packages/a/pom.xml test -DskipTests",
    ].join("\n");

    expect(jobExecutesPackageTests(extractJob(valid, "dedicated"), "packages/a")).toBe(true);
    expect(jobExecutesPackageTests(extractJob(commentOnly, "dedicated"), "packages/a")).toBe(false);
    expect(jobExecutesPackageTests(extractJob(unrelated, "dedicated"), "packages/a")).toBe(false);
    expect(jobExecutesPackageTests(extractJob(echoed, "dedicated"), "packages/a")).toBe(false);
    expect(jobExecutesPackageTests(extractJob(envPrefixed, "dedicated"), "packages/a")).toBe(true);
    expect(jobExecutesPackageTests(extractJob(unauditableBlock, "dedicated"), "packages/a")).toBe(
      false,
    );
    expect(jobExecutesPackageTests(extractJob(heredocDecoy, "dedicated"), "packages/a")).toBe(
      false,
    );
    expect(jobExecutesPackageTests(extractJob(maskedFailure, "dedicated"), "packages/a")).toBe(
      false,
    );
    expect(jobExecutesPackageTests(extractJob(backgrounded, "dedicated"), "packages/a")).toBe(
      false,
    );
    expect(jobExecutesPackageTests(extractJob(piped, "dedicated"), "packages/a")).toBe(false);
    expect(jobExecutesPackageTests(extractJob(skippedMaven, "dedicated"), "packages/a")).toBe(
      false,
    );
  });

  test("recognizes every shipped SDK test runner without accepting echoed commands", () => {
    const cases = [
      ["packages/android", "mvn -B -f packages/android/pom.xml test"],
      [
        "packages/csharp",
        "dotnet run --project packages/csharp/tests/Steward.Tests/Steward.Tests.csproj",
      ],
      ["packages/go", "go test ./..."],
      ["packages/java", "mvn -B -f packages/java/pom.xml test"],
      [
        "packages/python",
        "PYTHONPATH=packages/python python3 -m unittest discover -s packages/python/tests",
      ],
      [
        "packages/ruby",
        `ruby -Ipackages/ruby/lib -e 'Dir["packages/ruby/test/**/*_test.rb"].each { |file| require file }'`,
      ],
      ["packages/rust", "cargo test --locked --manifest-path packages/rust/Cargo.toml"],
      ["packages/swift", "swift test --package-path packages/swift"],
    ] as const;
    for (const [target, command] of cases) {
      const job = [
        "  dedicated:",
        "    steps:",
        "      - name: Test SDK",
        `        working-directory: ${target}`,
        `        run: ${command}`,
      ].join("\n");
      expect(jobExecutesPackageTests(extractJob(job, "dedicated"), target)).toBe(true);
      const echoed = [
        "  dedicated:",
        "    steps:",
        "      - name: Echo only",
        `        working-directory: ${target}`,
        `        run: echo ${command}`,
      ].join("\n");
      expect(jobExecutesPackageTests(extractJob(echoed, "dedicated"), target)).toBe(false);
    }
  });

  test("rejects adversarial environment prefixes without regex backtracking", () => {
    const command = `A=${'"" A='.repeat(20_000)}! echo packages/a`;
    const job = ["  dedicated:", "    steps:", `      - run: ${command}`].join("\n");
    expect(jobExecutesPackageTests(extractJob(job, "dedicated"), "packages/a")).toBe(false);
  });

  test("parses multiple quoted environment assignments and fails closed on malformed prefixes", () => {
    const jobFor = (command: string) =>
      extractJob(
        [
          "  dedicated:",
          "    steps:",
          "      - name: Test package",
          `        run: ${command}`,
        ].join("\n"),
        "dedicated",
      );
    expect(
      jobExecutesPackageTests(
        jobFor(`A="value with spaces" B='other value' bun test packages/a`),
        "packages/a",
      ),
    ).toBe(true);
    expect(
      jobExecutesPackageTests(jobFor(`A="unterminated bun test packages/a`), "packages/a"),
    ).toBe(false);
    expect(jobExecutesPackageTests(jobFor(`A= bun test packages/a`), "packages/a")).toBe(false);
    expect(
      jobExecutesPackageTests(jobFor(`A="value" echo bun test packages/a`), "packages/a"),
    ).toBe(false);
  });

  test("does not accept Ruby filename lookalikes as test commands", () => {
    for (const command of [
      "ruby packages/ruby/test/security_test.rbx packages/ruby",
      "ruby contest/security_test.rb packages/ruby",
    ]) {
      const job = extractJob(
        [
          "  dedicated:",
          "    steps:",
          "      - name: Test package",
          `        run: ${command}`,
        ].join("\n"),
        "dedicated",
      );
      expect(jobExecutesPackageTests(job, "packages/ruby")).toBe(false);
    }
  });

  test("ignores runner words and package paths in shell comments", () => {
    const job = extractJob(
      [
        "  dedicated:",
        "    steps:",
        "      - name: Test package",
        "        run: bun --help # test packages/a",
      ].join("\n"),
      "dedicated",
    );
    expect(jobExecutesPackageTests(job, "packages/a")).toBe(false);
  });
});
