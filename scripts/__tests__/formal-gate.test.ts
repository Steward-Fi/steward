import { describe, expect, it } from "bun:test";
import { existsSync, mkdtempSync, readdirSync, rmSync, symlinkSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { auditDafnySpec, auditQuintSpec, parseDriftHeader } from "../check-formal-vacuity";
import { scanContent } from "../check-hygiene";
import { defaultGateSpecs, evaluateVerdictsFailClosed, type GateStepSpec, runGate } from "../gate";

const REPO = resolve(import.meta.dir, "../..");

function withTmp<T>(fn: (dir: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), "stwd-gate-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function step(name: string, command: string[], extra: Partial<GateStepSpec> = {}): GateStepSpec {
  return { name, dependsOn: [], inputGlobs: [], command, ...extra };
}

describe("gate.ts fail-closed semantics", () => {
  it("passes and then serves a cache hit for an unchanged passing step", () =>
    withTmp((runsDir) => {
      const specs = [step("ok", ["true"])];
      const first = runGate({ root: REPO, specs, runsDir });
      expect(first.status).toBe("pass");
      expect(first.steps[0]?.status).toBe("pass");
      const second = runGate({ root: REPO, specs, runsDir });
      expect(second.steps[0]?.status).toBe("cached");
    }));

  it("never caches a failing step", () =>
    withTmp((runsDir) => {
      const specs = [step("bad", ["false"])];
      expect(runGate({ root: REPO, specs, runsDir }).status).toBe("fail");
      const again = runGate({ root: REPO, specs, runsDir });
      expect(again.steps[0]?.status).toBe("fail");
      expect(readdirSync(join(runsDir, "cache"))).toEqual([]);
    }));

  it("records downstream results without turning vacuity failure into a pass", () =>
    withTmp((runsDir) => {
      const specs = defaultGateSpecs(REPO).map((spec) => {
        const exit = spec.name === "formal-vacuity" ? 1 : (spec.expectExitCode ?? 0);
        return {
          ...spec,
          inputGlobs: [],
          requiredTool: undefined,
          command: [
            process.execPath,
            "-e",
            'console.log(process.argv[1]); console.error("diagnostic"); process.exit(Number(process.argv[2]))',
            spec.name,
            String(exit),
          ],
          env: { NODE_ENV: "test" },
          timeoutMs: 1000,
        };
      });
      const opts = { root: REPO, specs, runsDir, strictTools: true };
      for (const noCache of [false, true]) {
        const r = runGate({ ...opts, noCache });
        expect(r.status).toBe("fail");
        expect(r.failureReason).toBe("formal-vacuity: fail");
        expect(r.missingTargets).toEqual([]);
        expect(r.steps.map((s) => [s.name, s.status, s.exitCode])).toEqual([
          ["hygiene", "pass", 0],
          ["formal-vacuity", "fail", 1],
          ["dafny-verify", "pass", 0],
          ["quint-check", "pass", 0],
          ["itf-replay", "pass", 0],
          ["itf-mutant", "pass", 1],
          ["trace-checker", "pass", 0],
        ]);
        for (const s of r.steps) {
          expect(s.stdoutTail).toBe(s.name);
          expect(s.stderrTail).toBe("diagnostic");
        }
      }
      const warm = runGate(opts);
      expect(warm.status).toBe("fail");
      expect(warm.steps.map((s) => s.status)).toEqual([
        "pass",
        "fail",
        "cached",
        "cached",
        "cached",
        "cached",
        "cached",
      ]);
    }));

  it("reports a missing required downstream tool even with a warm pass cache", () =>
    withTmp((runsDir) => {
      const tool = "test-only-gate-tool";
      const options = { timeoutMs: 1000, env: { NODE_ENV: "test" } };
      const specs = [
        step("formal-vacuity", ["false"], { ...options, continueOnFailure: true }),
        step("quint-check", ["true"], {
          ...options,
          dependsOn: ["formal-vacuity"],
          requiredTool: tool,
          toolSearchDirs: [runsDir],
        }),
        step("itf-replay", ["true"], { ...options, dependsOn: ["quint-check"] }),
      ];
      symlinkSync(process.execPath, join(runsDir, tool));
      const opts = { root: REPO, specs, runsDir, strictTools: true };
      expect(runGate(opts).steps[1]?.status).toBe("pass");
      unlinkSync(join(runsDir, tool));
      const r = runGate(opts);
      expect(r.status).toBe("fail");
      expect(r.steps[1]).toMatchObject({
        name: "quint-check",
        status: "infra_fail",
        exitCode: 127,
      });
      expect(r.failureReason).toContain("quint-check: infra_fail");
      expect(r.failureReason).toContain("formal-vacuity: fail");
      expect(r.missingTargets).toEqual(["itf-replay"]);
    }));

  it("kills a step past its deadline with SIGKILL and reports infra_fail", () =>
    withTmp((runsDir) => {
      const specs = [step("slow", ["sleep", "5"], { timeoutMs: 300 })];
      const r = runGate({ root: REPO, specs, runsDir });
      expect(r.status).toBe("fail");
      expect(r.steps[0]?.status).toBe("infra_fail");
      expect(r.steps[0]?.timedOut).toBe(true);
    }));

  it("treats a missing tool as infra_fail under --strict-tools and never caches skips", () =>
    withTmp((runsDir) => {
      const specs = [step("tool", ["true"], { requiredTool: "definitely-not-a-real-tool-xyz" })];
      expect(runGate({ root: REPO, specs, runsDir, strictTools: true }).steps[0]?.status).toBe(
        "infra_fail",
      );
      const lax = runGate({ root: REPO, specs, runsDir });
      expect(lax.steps[0]?.status).toBe("skipped_tool_missing");
      expect(readdirSync(join(runsDir, "cache"))).toEqual([]);
    }));

  it("reports downstream targets as missing after an upstream failure", () =>
    withTmp((runsDir) => {
      const specs = [step("a", ["false"]), step("b", ["true"], { dependsOn: ["a"] })];
      const r = runGate({ root: REPO, specs, runsDir });
      expect(r.status).toBe("fail");
      expect(r.missingTargets).toEqual(["b"]);
    }));

  it("stops the plan on an ordinary failure unless the spec sets continueOnFailure", () =>
    withTmp((runsDir) => {
      const options = { timeoutMs: 1000, env: { NODE_ENV: "test" } };
      // Names alone grant nothing: even a step called formal-vacuity stops the
      // plan when continueOnFailure is unset.
      for (const failing of ["quint-check", "formal-vacuity"]) {
        const specs = [
          step("hygiene", ["true"], options),
          step(failing, ["false"], options),
          step("itf-replay", ["true"], { ...options, dependsOn: [failing] }),
          step("trace-checker", ["true"], { ...options, dependsOn: ["itf-replay"] }),
        ];
        const r = runGate({ root: REPO, specs, runsDir, strictTools: true, noCache: true });
        expect(r.status).toBe("fail");
        expect(r.steps.map((s) => [s.name, s.status])).toEqual([
          ["hygiene", "pass"],
          [failing, "fail"],
        ]);
        expect(r.missingTargets).toEqual(["itf-replay", "trace-checker"]);
        expect(r.failureReason).toContain(`${failing}: fail`);
      }
    }));

  it("stops on infra_fail even when the spec sets continueOnFailure", () =>
    withTmp((runsDir) => {
      const specs = [
        step("formal-vacuity", ["sleep", "5"], { timeoutMs: 300, continueOnFailure: true }),
        step("quint-check", ["true"], { dependsOn: ["formal-vacuity"], timeoutMs: 1000 }),
      ];
      const r = runGate({ root: REPO, specs, runsDir, strictTools: true, noCache: true });
      expect(r.status).toBe("fail");
      expect(r.steps.map((s) => [s.name, s.status])).toEqual([["formal-vacuity", "infra_fail"]]);
      expect(r.steps[0]?.timedOut).toBe(true);
      expect(r.missingTargets).toEqual(["quint-check"]);
    }));

  it("honours expectExitCode (mutant runs must fail)", () =>
    withTmp((runsDir) => {
      const specs = [step("mutant", ["sh", "-c", "exit 1"], { expectExitCode: 1 })];
      expect(runGate({ root: REPO, specs, runsDir }).status).toBe("pass");
      const survived = [step("mutant2", ["true"], { expectExitCode: 1 })];
      expect(runGate({ root: REPO, specs: survived, runsDir }).status).toBe("fail");
    }));

  it("writes a JSON receipt", () =>
    withTmp((runsDir) => {
      const r = runGate({ root: REPO, specs: [step("ok", ["true"])], runsDir });
      expect(existsSync(r.receiptPath)).toBe(true);
      expect(r.expectedTargets).toEqual(["ok"]);
    }));

  it("rejects empty manifests and duplicate steps", () => {
    expect(evaluateVerdictsFailClosed([], [], new Map(), true).passed).toBe(false);
    const s = {
      name: "x",
      status: "pass" as const,
      inputHash: "",
      cached: false,
      exitCode: 0,
      signalCode: null,
      timedOut: false,
      durationMs: 0,
      stdoutTail: "",
      stderrTail: "",
    };
    expect(evaluateVerdictsFailClosed(["x"], [s, s], new Map(), true).passed).toBe(false);
  });
});

describe("check-formal-vacuity.ts", () => {
  const good = [
    "// covered_files: packages/policy-engine/src/engine.ts",
    "// last_checked_sha: efc5b210",
    "module m {",
    "  var x: int",
    "  val inv = x >= 0",
    "  run mReachableTest = init.then(step).expect(x == 1 and inv)",
    "  run mRejectTest = init.then(step).expect(x == 0 and inv)",
    "}",
  ].join("\n");

  it("parses drift headers", () => {
    expect(parseDriftHeader(good)).toEqual({
      coveredFiles: ["packages/policy-engine/src/engine.ts"],
      lastCheckedSha: "efc5b210",
      rawSha: "efc5b210",
    });
  });

  it("accepts a well-formed spec", () => {
    expect(auditQuintSpec("x.qnt", good)).toEqual([]);
  });

  const rulesFor = (src: string) => auditQuintSpec("x.qnt", src).map((f) => f.rule);

  it("rejects missing headers, tautologies, bypasses, and missing witnesses", () => {
    expect(rulesFor(good.replace(/^\/\/ covered_files.*$/m, ""))).toContain(
      "require-covered-files",
    );
    expect(rulesFor(good.replace("efc5b210", "HEAD"))).toContain("require-last-checked-sha");
    expect(rulesFor(good.replace("val inv = x >= 0", "val inv = true"))).toContain(
      "no-trivial-invariant",
    );
    expect(rulesFor(good.replace("var x: int", "var x: int\n  assume a = x > 0"))).toContain(
      "no-assume",
    );
    expect(rulesFor(good.replace(".expect(x == 1 and inv)", ".expect(true)"))).toContain(
      "no-trivial-expect",
    );
    expect(rulesFor(good.replace("mRejectTest", "mOtherTest"))).toContain(
      "require-adversarial-witness",
    );
    expect(rulesFor(good.replace("mReachableTest", "mOtherTest"))).toContain(
      "require-reachability-witness",
    );
    expect(rulesFor(good.replace("x == 0 and inv", "x == 0"))).toContain(
      "witness-does-not-check-inv",
    );
  });

  it("rejects covered files that do not exist on disk", () => {
    const src = good.replace("engine.ts", "does-not-exist.ts");
    expect(auditQuintSpec("x.qnt", src, REPO).map((f) => f.rule)).toContain("covered-file-missing");
  });

  it("rejects an unknown last_checked_sha", () => {
    const src = good.replace("efc5b210", "deadbeefdeadbeef");
    expect(auditQuintSpec("x.qnt", src, REPO).map((f) => f.rule)).toContain(
      "last-checked-sha-unknown",
    );
  });
});

describe("check-hygiene.ts", () => {
  it("flags assembled forbidden tokens and ignores normal text", () => {
    const hits = (s: string) => scanContent("f", s).map((v) => v.rule);
    expect(hits(`cd /${"Users"}/someone/repo`)).toContain("local-home-path");
    expect(hits("/home/steward/.bun/bin/bun")).toEqual([]);
    expect(hits(`see #${"cc"}-ops`)).toContain("internal-channel-tag");
    expect(hits(`${"Nin"}th Rock`)).toContain("private-business-name");
    expect(hits("policy engine evaluates rules")).toEqual([]);
  });

  it("does not trip on its own source", () => {
    const self = Bun.file(join(REPO, "scripts/check-hygiene.ts"));
    return self.text().then((src) => {
      expect(scanContent("scripts/check-hygiene.ts", src)).toEqual([]);
    });
  });
});

describe("Dafny formal gate", () => {
  const file = "packages/invariants/dafny/delegation_attenuation.dfy";
  const header = "// covered_files: a.ts\n// last_checked_sha: 1234567\n";
  it("requires covered files, a valid pin and a real postcondition", () => {
    expect(
      auditDafnySpec(file, '/* ensures x */ // ensures y\n"ensures z"').map((f) => f.rule),
    ).toEqual(["require-covered-files", "require-last-checked-sha", "require-ensures"]);
    expect(
      auditDafnySpec(file, header + "lemma Plus(x:int) ensures x+1 > x {} // assume false"),
    ).toEqual([]);
  });
  const proof = "lemma Plus(x:int) ensures x+1 > x {}";
  for (const [rule, examples] of [
    [
      "no-verify-false",
      ["{:verify false}", "{:verify /* nested /* x */ */\n false }", "@Verify(false)"],
    ],
    ["no-unproved-axiom", ["{:axiom }", "@Axiom"]],
    [
      "no-selective-verification",
      ["{:only}", "@VerifyOnly", "{:selective_checking}", "{:start_checking_here}"],
    ],
    ["no-external-contract", ["{:extern}", "{:synthesize}", "@Synthesize"]],
    ["no-assumed-state", ["{:assumption}", "{:assume_concurrent}"]],
    [
      "no-assumed-termination",
      ["{:termination false}", "@AssumeCrossModuleTermination", "{:AssumeCrossModuleTermination}"],
    ],
    ["no-ignored-proof", ["{:ignore}", "{:verified_under}"]],
    ["no-verifier-options", ["{:options}", "@Options", "{:nowarn}"]],
    ["no-custom-fuel", ["{:fuel 0,0}", "@Fuel(0,0)"]],
    [
      "no-assume",
      ['var s := "//"; assume false;', "assume {:axiom} false;", "assume x;", "(assume x; x)"],
    ],
    ["no-expect", ["expect false;"]],
    ["no-include", ['include "outside.dfy"']],
    ["no-abstract-module", ["abstract module M {}"]],
    [
      "no-impossible-requires",
      ["requires false", "requires (0 == 1)", "requires 12 == 13 ensures x > 0"],
    ],
    ["no-trivial-ensures", ["ensures\n (true)"]],
    ["no-decreases-star", ["decreases /* reason */ *"]],
  ] as const) {
    for (const code of examples) {
      it(`rejects ${code} across lines but ignores comments`, () => {
        const multiline = code.replace(/(\{:|@|\bassume\b|^(?!var\b)\w+)/, "$1\n");
        for (const text of [code, multiline]) {
          expect(auditDafnySpec(file, header + text)).toContainEqual(
            expect.objectContaining({ rule, line: 3 }),
          );
          expect(auditDafnySpec(file, `${header}/* ${text} */\n${proof}`)).toEqual([]);
        }
      });
    }
  }
  it("allows proof splitting, nonliteral preconditions and attribute text in strings", () => {
    expect(
      auditDafnySpec(
        file,
        header +
          `@IsolateAssertions
      lemma {:vcs_split_on_every_assert} Plus(x:int)
        requires 0 == 1 + x
        requires false || x < 0
        requires 12 == 12
        ensures x+1 > x { var s := "@Axiom"; }`,
      ),
    ).toEqual([]);
  });
  it("verifies the proof with a strict tool requirement", () => {
    const spec = defaultGateSpecs(REPO).find((s) => s.name === "dafny-verify");
    expect(spec?.requiredTool).toBe("dafny");
    expect(spec?.command).toContain(file);
    expect(spec?.command.join(" ")).not.toMatch(/--allow-(?:warnings|axioms)/);
    expect(spec?.dependsOn).toContain("formal-vacuity");
  });
});
