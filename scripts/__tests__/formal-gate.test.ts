import { describe, expect, it } from "bun:test";
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { auditFindings, type DafnyRunner, resolvedFindings } from "../check-dafny-soundness";
import {
  auditDafnySpec,
  auditQuintSpec,
  auditResolvedDafny,
  lexDafny,
  parseDriftHeader,
} from "../check-formal-vacuity";
import { scanContent } from "../check-hygiene";
import {
  defaultGateSpecs,
  evaluateVerdictsFailClosed,
  type GateStepSpec,
  resolveExecutionOrder,
  runGate,
} from "../gate";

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
          ["dafny-audit", "pass", 0],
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
  // [rule, on one line, the same tokens spread over lines]
  const rejected: readonly (readonly [string, string, string])[] = [
    ["no-verify-false", "{:verify false}", "{:verify /* nested /* x */ */\n false }"],
    ["no-verify-false", "@Verify(false)", "@\nVerify(false)"],
    ["no-unproved-axiom", "{:axiom }", "{\n:\naxiom }"],
    ["no-unproved-axiom", "@Axiom", "@ // why\nAxiom"],
    ["no-selective-verification", "{:only}", "{:\nonly}"],
    ["no-selective-verification", "@VerifyOnly", "@\nVerifyOnly"],
    ["no-selective-verification", "{:selective_checking}", "{:\nselective_checking}"],
    ["no-selective-verification", "{:start_checking_here}", "{:\nstart_checking_here}"],
    ["no-external-contract", "{:extern}", "{:\nextern}"],
    ["no-external-contract", "{:synthesize}", "{:\nsynthesize}"],
    ["no-external-contract", "@Synthesize", "@\nSynthesize"],
    ["no-assumed-state", "{:assumption}", "{:\nassumption}"],
    ["no-assumed-state", "{:assume_concurrent}", "{:\nassume_concurrent}"],
    ["no-assumed-termination", "{:termination false}", "{:\ntermination\nfalse}"],
    ["no-assumed-termination", "@AssumeCrossModuleTermination", "@\nAssumeCrossModuleTermination"],
    ["no-ignored-proof", "{:ignore}", "{:\nignore}"],
    ["no-ignored-proof", "{:verified_under}", "{:\nverified_under}"],
    ["no-verifier-options", "{:options}", "{:\noptions}"],
    ["no-verifier-options", "@Options", "@\nOptions"],
    ["no-verifier-options", "{:nowarn}", "{:\nnowarn}"],
    ["no-custom-fuel", "{:fuel 0,0}", "{:\nfuel 0,0}"],
    ["no-custom-fuel", "@Fuel(0,0)", "@\nFuel(0,0)"],
    ["no-assume", "assume false;", "assume\nfalse;"],
    ["no-assume", "assume {:axiom} false;", "assume\n{:axiom}\nfalse;"],
    ["no-assume", "(assume x; x)", "(assume\nx; x)"],
    ["no-expect", "expect false;", "expect\nfalse;"],
    ["no-include", 'include "outside.dfy"', 'include\n"outside.dfy"'],
    ["no-abstract-module", "abstract module M {}", "abstract\nmodule M {}"],
    ["no-replaceable-module", "replaceable module M {}", "replaceable\nmodule M {}"],
    ["no-replaceable-module", "module N replaces M {}", "replaces\nM {}"],
    ["no-trait", "trait T { lemma L() ensures false }", "trait\nT { lemma L() ensures false }"],
    ["no-iterator", "iterator I() yields (x: int)", "iterator\nI() yields (x: int)"],
    ["no-unchecked-witness", "witness *", "witness\n/* any */ *"],
    ["no-impossible-requires", "requires false", "requires\nfalse"],
    ["no-impossible-requires", "requires (0 == 1)", "requires\n(0 == 1)"],
    [
      "no-impossible-requires",
      "requires 12 == 13 ensures x > 0",
      "requires 12\n== 13\nensures x > 0",
    ],
    ["no-trivial-ensures", "ensures (true)", "ensures\n (true)"],
    ["no-decreases-star", "decreases *", "decreases /* reason */\n*"],
  ];
  for (const [rule, oneLine, multiline] of rejected) {
    it(`rejects ${oneLine} on one line and across lines, but not in a comment`, () => {
      expect(multiline).toContain("\n");
      expect(multiline).not.toBe(oneLine);
      for (const text of [oneLine, multiline]) {
        expect(auditDafnySpec(file, header + text)).toContainEqual(
          expect.objectContaining({ rule, line: 3 }),
        );
        expect(auditDafnySpec(file, `${header}/* ${text} */\n${proof}`)).toEqual([]);
        expect(auditDafnySpec(file, `${header}// ${oneLine}\n${proof}`)).toEqual([]);
      }
    });
  }

  // Each prefix is valid Dafny 4.11 that ends outside any literal or comment,
  // so the axiom after it is live code. Verified against the 4.11 scanner.
  const axiom = "@Axiom lemma Boom() ensures false";
  const live: readonly (readonly [string, string])[] = [
    ["escaped double quote character", String.raw`const q := '\"'`],
    ["escaped single quote character", String.raw`const q := '\''`],
    ["double quote character", `const q := '"'`],
    ["escaped backslash character", String.raw`const q := ('\\')`],
    ["newline, tab and nul characters", String.raw`const q := ['\n', '\t', '\r', '\0']`],
    ["short unicode escape", String.raw`const q := '\U{22}'`],
    ["long unicode escape", String.raw`const q := '\U{000022}'`],
    ["character beyond the basic plane", "const q := '\u{1F600}'"],
    ["slash character before a quote in a comment", "const q := '/' /* ' */"],
    ["primed identifier", "const x' := 1 const y := x'"],
    ["doubly primed identifier", "const x'' := 1 const y := x''"],
    ["identifier starting with a prime", "const 'a := 1"],
    ["identifier wrapped in primes", "const 'ab' := 1"],
    ["identifier with inner primes", "const a'b' := 1"],
    ["primed identifier before a character", `const ?a' := '"' const _b := ?a'`],
    ["character after a tuple", `const q := (1,'"').0`],
    ["string ending in an escaped backslash", String.raw`const q := "a\\"`],
    ["string with an escaped quote", String.raw`const q := "a\"" const r := "/*"`],
    ["string with a unicode escape", String.raw`const q := "\U{22}"`],
    ["string holding a line comment opener", `const q := "//" /* " */`],
    ["verbatim string with a doubled quote", `const q := @"a"""`],
    ["verbatim string ending in a backslash", `const q := @"a\\"`],
    ["verbatim string over lines", `const q := @"x\n""\n"`],
    ["nested block comment holding a quote", `/* a /* b */ " */`],
    ["line comment holding a block opener", `// /* "`],
    ["block comment holding a line opener", `/* // */`],
    ["block comment opened by slash star slash", `/* " */ const q := 1 /*/ " */`],
    ["line comment ended by a carriage return", `const q := 1 // "\r`],
    ["scientific and hexadecimal numbers", "const q := 1e5 const w := 1.5e3 const h := 0x1F"],
  ];
  for (const [name, prefix] of live) {
    it(`sees an axiom after ${name}`, () => {
      // A trailing string, as in the reported exploit, must not re-pair quotes.
      for (const suffix of ["", '\nconst r := ""', "\nconst r := 'c'"]) {
        const findings = auditDafnySpec(file, `${header}${prefix}\n${axiom}${suffix}`);
        expect(findings.map((f) => f.rule)).toEqual(["no-unproved-axiom"]);
      }
      expect(auditDafnySpec(file, `${header}${prefix}\n${proof}`)).toEqual([]);
    });
  }
  it("ends a line comment at a carriage return, as Dafny does", () => {
    const text = `${header}${proof} // c\r @Axiom lemma Boom() ensures false\n`;
    expect(auditDafnySpec(file, text).map((f) => f.rule)).toEqual(["no-unproved-axiom"]);
  });
  it("blanks literals and comments only, keeping line breaks", () => {
    const { code, errors } = lexDafny(
      `var x' := '\\"'; // c\nvar s := @"a""b\nc" + "d\\"e"; /* f\n*/ g`,
    );
    expect(errors).toEqual([]);
    expect(code.replace(/ +/g, " ")).toBe("var x' := ; \nvar s := \n + ; \n g");
  });
  // Dafny 4.11 rejects each of these. Report them rather than guess where the
  // literal ends: a wrong guess could hide whatever follows.
  for (const [name, text] of [
    ["an unterminated string", 'const q := "a'],
    ["a line break in a string", 'const q := "a\nb"'],
    ["an escaped line break in a string", 'const q := "a\\\n"'],
    ["a legacy unicode escape", String.raw`const q := "\u0022"`],
    ["an unknown character escape", String.raw`const q := '\x'`],
    ["an unterminated block comment", "/* a /* b */"],
    ["an unterminated verbatim string", 'const q := @"a""'],
    ["a quote directly after a number", `const q := 1e5'"'`],
    ["a letter outside ASCII", "@\u0410xiom lemma Boom() ensures false"],
    ["a control character", "const q := 1 \u0000"],
  ] as const) {
    it(`refuses ${name}`, () => {
      expect(auditDafnySpec(file, `${header}${text}\n${proof}`).map((f) => f.rule)).toContain(
        "unlexable-dafny",
      );
    });
  }
  it("catches the escaped quote exploit in the real proof", () => {
    const real = readFileSync(join(REPO, file), "utf8");
    expect(auditDafnySpec(file, real)).toEqual([]);
    const exploit = [
      String.raw`const q := '\"'`,
      "@Axiom",
      "lemma Boom() ensures false",
      "lemma Bad(x: int) ensures x == x + 1 { Boom(); }",
      'const r := ""',
    ].join("\n");
    expect(auditDafnySpec(file, `${real}\n${exploit}\n`)).toEqual([
      expect.objectContaining({ rule: "no-unproved-axiom", line: real.split("\n").length + 2 }),
    ]);
  });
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
  it("runs all three proof layers for the documented local target", () => {
    const order = resolveExecutionOrder(defaultGateSpecs(REPO), "dafny-audit").map((s) => s.name);
    expect(order).toEqual(["formal-vacuity", "dafny-verify", "dafny-audit"]);
    const playbook = readFileSync(join(REPO, "docs/playbooks/formal-verification.md"), "utf8");
    expect(playbook).toContain("scripts/gate.ts --target dafny-audit --strict-tools --no-cache");
    expect(playbook).not.toContain("--target dafny-verify");
  });
  // `?` and `'` are identifier characters in Dafny, so these are plain names.
  const named = [
    "module M {",
    "  predicate iterator?() { true }",
    "  predicate method?() { false }",
    "  predicate trait?() { true }",
    "  predicate assume'() { true }",
    "  predicate _expect() { true }",
    "  const include2 := 1",
    "  const replaces? := 2",
    "  lemma Named()",
    "    ensures iterator?() && !method?() && trait?() && assume'() && _expect()",
    "  {}",
    "}",
  ].join("\n");
  it("accepts identifiers that only resemble keywords, in both scans", () => {
    expect(auditDafnySpec(file, header + named)).toEqual([]);
    // As `dafny resolve --rprint` 4.11 prints the same module.
    const printed = [
      "module M {",
      "  predicate iterator?()",
      "  {",
      "    true",
      "  }",
      "",
      "  predicate method?()",
      "  {",
      "    false",
      "  }",
      "",
      "  const replaces?: int := 2",
      "",
      "  lemma Named()",
      "    ensures iterator?() && !method?() && trait?() && assume'() && _expect()",
      "  {",
      "  }",
      "}",
      "",
    ].join("\n");
    expect(auditResolvedDafny(file, printed)).toEqual([]);
  });
  it("still rejects the real keywords next to such identifiers", () => {
    const rules = (text: string) => auditDafnySpec(file, header + text).map((f) => f.rule);
    expect(rules(`${named}\niterator I() yields (x: int) { }`)).toEqual(["no-iterator"]);
    expect(rules(`${named}\ntrait T { }`)).toEqual(["no-trait"]);
    expect(rules(`${named}\nlemma L() { assume iterator?(); }`)).toEqual(["no-assume"]);
    expect(rules(`${proof}\nlemma L() ensures true? ensures (true) {}`)).toEqual([
      "no-trivial-ensures",
    ]);
    const bodyless = "module M {\n  method Mt()\n\n  predicate method?()\n  {\n    true\n  }\n}\n";
    expect(auditResolvedDafny(file, bodyless)).toEqual([
      expect.objectContaining({ rule: "require-body", line: 2 }),
    ]);
  });
  it("audits the proof with Dafny's own tools and no axiom allowance", () => {
    const spec = defaultGateSpecs(REPO).find((s) => s.name === "dafny-audit");
    expect(spec?.requiredTool).toBe("dafny");
    expect(spec?.command.slice(0, 2)).toEqual(["bun", "scripts/check-dafny-soundness.ts"]);
    expect(spec?.command).toContain(file);
    expect(spec?.continueOnFailure).not.toBe(true);
    const source = readFileSync(join(REPO, "scripts/check-dafny-soundness.ts"), "utf8");
    expect(lexDafny(source).code).not.toMatch(/--allow-(?:warnings|axioms)/);
  });

  // Text as `dafny resolve --rprint` 4.11 prints it.
  const resolved = (members: string) => `// x.dfy\n\nmodule M {\n${members}\n}\n`;
  const withBodies = resolved(
    [
      "  /* CALL GRAPH for module M:",
      "   * SCC at height 0:",
      "   *   lemma Hidden() ensures false",
      "   */",
      "  @IsolateAssertions lemma {:vcs_split_on_every_assert} {:isolate_assertions} Fine()",
      "    ensures 1 == 1",
      "  {",
      '    ghost var s: string := "lemma Hidden() ensures false";',
      "  }",
      "",
      "  function BM(): int",
      "  {",
      "    1",
      "  } by method /* ensures #result == BM() */ {",
      "    return 1;",
      "  }",
      "",
      "  opaque ghost function OP(): int",
      "  {",
      "    2",
      "  }",
      "",
      "  static lemma {:axiom} {:auto_generated} {:opaque_reveal} {:verify false} {:revealedFunction OP} reveal_OP()",
      "",
      "  type G = x: int",
      "    | x == 1",
      "    ghost witness 1",
      "",
      "  class C {",
      "    constructor ()",
      "    {",
      "    }",
      "  }",
      "  /*-- non-null type",
      "  type {:axiom} C(==) = c: C? | c != null /*special witness*/",
      "  */",
    ].join("\n"),
  );
  it("accepts a resolved program in which every declaration has a body", () => {
    expect(auditResolvedDafny(file, withBodies)).toEqual([]);
  });
  for (const [rule, members] of [
    ["require-body", "  lemma Boom()\n    ensures false"],
    ["require-body", "  ghost function F(): int\n    ensures false"],
    ["require-body", "  ghost predicate P(x: int)"],
    ["require-body", "  method Mt() returns (r: int)"],
    ["require-body", "  least lemma LL(x: int)\n    ensures false"],
    ["require-body", "  twostate lemma TL()\n    ensures false"],
    ["require-body", "  trait T {\n    lemma TB()\n      ensures false\n  }"],
    ["require-body", "  class C {\n    constructor ()\n      ensures false\n  }"],
    ["require-body", "  lemma Empty() returns (e: E)"],
    // A body that belongs to the next declaration does not count.
    ["require-body", "  lemma Boom()\n    ensures false\n\n  lemma Ok()\n  {\n  }"],
    // Only the generated reveal lemma may lack one, and only without a contract.
    [
      "require-body",
      "  static lemma {:axiom} {:auto_generated} {:opaque_reveal} {:verify false} {:revealedFunction OP} reveal_OP()\n    ensures false",
    ],
    ["require-body", "  lemma {:auto_generated} {:opaque_reveal} reveal_OP()"],
    ["no-unproved-axiom", "  lemma {:axiom} Boom()\n    ensures false\n  {\n  }"],
    ["no-unchecked-witness", "  type E = x: int\n    | false\n    witness *"],
  ] as const) {
    it(`rejects a resolved program containing ${members.trim().split("\n")[0]}`, () => {
      expect(auditResolvedDafny(file, resolved(members)).map((f) => f.rule)).toContain(rule);
    });
  }
  it("rejects resolved replaceable and abstract modules", () => {
    for (const head of ["replaceable module M", "abstract module M", "module N replaces M"]) {
      const text = `${head} {\n  lemma Ok()\n  {\n  }\n}\n`;
      expect(auditResolvedDafny(file, text).map((f) => f.rule)).toEqual(["no-abstract-module"]);
    }
  });
  it("requires exactly zero dafny audit findings and fails closed otherwise", () => {
    const ok = "\nDafny auditor completed with 0 findings\n";
    const runner =
      (exitCode: number, output: string): DafnyRunner =>
      (args) => {
        expect(args).toEqual(["audit", "a.dfy", "b.dfy"]);
        return { exitCode, output };
      };
    const files = ["a.dfy", "b.dfy"];
    expect(auditFindings(files, runner(0, ok))).toEqual([]);
    for (const [exitCode, output] of [
      [0, "a.dfy(1,2): Warning: Boom: axiom\nDafny auditor completed with 1 findings\n"],
      [0, ""],
      [2, ok],
      [0, ok + ok],
      [0, `a.dfy(1,2): Warning: something else\n${ok}`],
      [0, "Dafny auditor completed with 00 findings and more\n"],
    ] as const) {
      expect(auditFindings(files, runner(exitCode, output)).length).toBeGreaterThan(0);
    }
  });
  it("fails closed when dafny resolve fails or prints nothing", () =>
    withTmp((dir) => {
      const printed = join(dir, "resolved.dfy");
      const runner =
        (exitCode: number, text: string | null): DafnyRunner =>
        (args) => {
          expect(args).toEqual(["resolve", "--rprint", printed, "a.dfy"]);
          if (text !== null) writeFileSync(printed, text);
          return { exitCode, output: "1 parse errors" };
        };
      const rules = (r: DafnyRunner) => resolvedFindings("a.dfy", r, dir).map((f) => f.rule);
      expect(rules(runner(0, withBodies))).toEqual([]);
      // The previous run's output must not be read again.
      expect(rules(runner(0, null))).toEqual(["dafny-resolve-failed"]);
      expect(rules(runner(2, withBodies))).toEqual(["dafny-resolve-failed"]);
      expect(rules(runner(0, " \n"))).toEqual(["dafny-resolve-failed"]);
      expect(rules(runner(0, resolved("  lemma Boom()\n    ensures false")))).toEqual([
        "require-body",
      ]);
    }));
});
