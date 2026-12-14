import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  assertCompleteCoverage,
  assertRealPgProofInventory,
  assertWalletE2EInventory,
  checkCiTestInventory,
  extractJob,
  extractUnitMatrix,
  jobExecutesPackageTests,
  REAL_PG_PROOFS,
  repositoryTestTargets,
} from "../check-ci-test-inventory";

const PM_FILE = "packages/plugin-trading/src/__tests__/trade-polymarket-loser.real-pg.test.ts";
const CAS_FILE = "packages/plugin-trading/src/__tests__/trade-reconcile-cas.real-pg.test.ts";
const PM_STEP_HEADER = "      - name: Polymarket reconcile CAS and venue lease (real Postgres)";
const CAS_STEP_HEADER = "      - name: Trade reconciliation CAS and venue lease (real Postgres)";
const CAS_SKIP_GUARD =
  "          ! grep -Eq '^[[:space:]]*[1-9][0-9]* skip$' \"$RUNNER_TEMP/trade-cas.log\"\n";
const CAS_PASS_GUARD = "          grep -Eq '^[[:space:]]*7 pass$' \"$RUNNER_TEMP/trade-cas.log\"\n";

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

describe("CI test inventory", () => {
  test("the repository workflows cover every test-bearing workspace package", () => {
    expect(() => checkCiTestInventory()).not.toThrow();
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

  test("real-PG race proofs are pinned to guarded steps in both workflows", () => {
    expect(() => assertRealPgProofInventory(process.cwd())).not.toThrow();
    withRealPgFixture((root) => {
      expect(() => assertRealPgProofInventory(root)).not.toThrow();
    });
  });

  test("real-PG inventory fails when a proof step is removed from one workflow", () => {
    for (const workflow of ["ci.yml", "pr.yml"] as const) {
      withRealPgFixture((root, write) => {
        write(workflow, (source) => removeStep(source, PM_STEP_HEADER));
        expect(() => assertRealPgProofInventory(root)).toThrow(
          `.github/workflows/${workflow} job integration must run ${PM_FILE} in exactly one step (found 0)`,
        );
      });
    }
  });

  test("real-PG inventory fails when the no-skip or pass guard is removed", () => {
    for (const guard of [CAS_SKIP_GUARD, CAS_PASS_GUARD]) {
      withRealPgFixture((root, write) => {
        write("ci.yml", (source) => replaceOnce(source, guard, ""));
        expect(() => assertRealPgProofInventory(root)).toThrow(
          `.github/workflows/ci.yml step for ${CAS_FILE} lacks its pass-count and no-skip guard`,
        );
      });
    }
  });

  test("real-PG inventory rejects guards that fail open or bind to another log", () => {
    const runner = `bun test ./${CAS_FILE} 2>&1 | tee "$RUNNER_TEMP/trade-cas.log"`;
    for (const [from, to] of [
      [runner, `${runner} || true`],
      [runner, `bun test ./${CAS_FILE} 2>&1 | tee "$RUNNER_TEMP/other.log"`],
      [
        "set -eo pipefail\n          NO_COLOR=1 NODE_ENV=test bun test ./" + CAS_FILE,
        "set -e\n          NO_COLOR=1 NODE_ENV=test bun test ./" + CAS_FILE,
      ],
      [
        `${runner}\n          grep -Eq '^[[:space:]]*7 pass$'`,
        `${runner}\n          grep -Eq '^[[:space:]]*0 pass$'`,
      ],
    ]) {
      withRealPgFixture((root, write) => {
        write("ci.yml", (source) => replaceOnce(source, from, to));
        expect(() => assertRealPgProofInventory(root)).toThrow(
          "lacks its pass-count and no-skip guard",
        );
      });
    }
    withRealPgFixture((root, write) => {
      write("pr.yml", (source) =>
        replaceOnce(
          source,
          `${CAS_STEP_HEADER}\n        env: *race_postgres_env\n`,
          `${CAS_STEP_HEADER}\n        continue-on-error: true\n        env: *race_postgres_env\n`,
        ),
      );
      expect(() => assertRealPgProofInventory(root)).toThrow("is conditional or may fail open");
    });
  });

  test("real-PG inventory fails when the race env anchor is removed or resolves elsewhere", () => {
    withRealPgFixture((root, write) => {
      write("pr.yml", (source) =>
        replaceOnce(
          source,
          `${CAS_STEP_HEADER}\n        env: *race_postgres_env\n`,
          `${CAS_STEP_HEADER}\n        env:\n          DATABASE_URL: "postgres://steward:steward_ci@localhost:5432/steward_test"\n`,
        ),
      );
      expect(() => assertRealPgProofInventory(root)).toThrow(
        `.github/workflows/pr.yml step for ${CAS_FILE} does not use the race_postgres_env anchor`,
      );
    });
    withRealPgFixture((root, write) => {
      write("ci.yml", (source) =>
        replaceOnce(
          source,
          `env: &race_postgres_env\n          DATABASE_URL: "postgres://`,
          `env: &race_postgres_env\n          DATABASE_URL: "file://`,
        ),
      );
      expect(() => assertRealPgProofInventory(root)).toThrow(
        "does not resolve a Postgres DATABASE_URL",
      );
    });
  });

  test("real-PG inventory rejects unregistered race steps and marker files", () => {
    withRealPgFixture((root, write) => {
      write("ci.yml", (source) =>
        replaceOnce(
          source,
          PM_STEP_HEADER,
          [
            "      - name: New lock proof (real Postgres)",
            "        env: *race_postgres_env",
            "        run: bun test ./packages/api/src/__tests__/new-lock.integration.test.ts",
            "",
            PM_STEP_HEADER,
          ].join("\n"),
        ),
      );
      expect(() => assertRealPgProofInventory(root)).toThrow(
        ".github/workflows/ci.yml has an unregistered race_postgres_env step: packages/api/src/__tests__/new-lock.integration.test.ts",
      );
    });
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

  test("real-PG inventory fails when the two workflows' proof steps drift apart", () => {
    withRealPgFixture((root, write) => {
      write("ci.yml", (source) =>
        replaceOnce(
          source,
          stepText(source, PM_STEP_HEADER),
          stepText(source, PM_STEP_HEADER).replaceAll("7 pass", "6 pass"),
        ),
      );
      expect(() => assertRealPgProofInventory(root)).toThrow(
        `.github/workflows/ci.yml real-PG step for ${PM_FILE} diverges from .github/workflows/pr.yml`,
      );
    });
    withRealPgFixture((root, write) => {
      write("pr.yml", (source) => {
        const step = stepText(source, PM_STEP_HEADER);
        return replaceOnce(source, step, step + step);
      });
      expect(() => assertRealPgProofInventory(root)).toThrow("(found 2)");
    });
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
