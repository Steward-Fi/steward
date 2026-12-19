import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  __setRlsReadinessFaultForTests,
  RLS_READINESS_CODES,
  RlsReadinessError,
  rlsReadinessEnforced,
} from "@stwd/db";
import { redactedThrownDiagnostics } from "@stwd/shared";
import { assertProxyRlsReady } from "../../../proxy/src/startup-rls";
import { createRlsReadinessGate, decideRlsReadiness } from "../rls-readiness";
import {
  createRlsCatalogCache,
  createRlsDeploymentProbe,
  retainBounded,
  rlsFailureCode,
} from "../rls-signals";
import { __resetWorkerRlsReadinessForTests, ensureWorkerRlsReady } from "../worker";

// The reset seam is refused outside NODE_ENV=test. Suites also run under
// NODE_ENV=production and Worker hydration can copy production bindings into
// process.env, so call the seam under an explicit test env and restore after.
function resetWorkerGate(now?: () => number): void {
  const previous = process.env.NODE_ENV;
  process.env.NODE_ENV = "test";
  try {
    __resetWorkerRlsReadinessForTests(now);
  } finally {
    if (previous === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previous;
  }
}

const ROLES = {
  STEWARD_APP_DATABASE_ROLE: "steward_app",
  STEWARD_PLATFORM_DATABASE_ROLE: "steward_platform",
  STEWARD_BOOTSTRAP_DATABASE_ROLE: "steward_bootstrap_owner",
  STEWARD_MIGRATION_DATABASE_ROLE: "steward_migrator",
};
const PG = { DATABASE_URL: "postgresql://rls.invalid/steward", ...ROLES };
const apiRoot = join(import.meta.dir, "..");

type Env = Record<string, string | undefined>;
type Verdict = string;

function deferred() {
  let resolve!: () => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<void>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function codeOf(error: unknown): string {
  return error instanceof RlsReadinessError ? error.code : "untyped";
}

// Bun startup and /ready (1b) call decideRlsReadiness directly.
function bunVerdict(env: Env): Verdict {
  try {
    const d = decideRlsReadiness(env, { pgliteOverride: false });
    return d.kind === "skip" ? `skip:${d.reason}` : "check";
  } catch (error) {
    return codeOf(error);
  }
}

// Workers run the same decision through the isolate gate.
async function workerVerdict(env: Env): Promise<Verdict> {
  resetWorkerGate();
  let checked = false;
  try {
    await ensureWorkerRlsReady(
      { ...env } as never,
      (async () => {
        checked = true;
      }) as never,
    );
    return checked ? "check" : "skip:unenforced-env";
  } catch (error) {
    return codeOf(error);
  }
}

describe("RLS readiness env policy", () => {
  const matrix: Array<[string, Env, Verdict]> = [
    ["production", { NODE_ENV: "production", ...PG }, "check"],
    ["staging", { NODE_ENV: "staging", ...PG }, "check"],
    ["unset", { ...PG }, "check"],
    ["empty", { NODE_ENV: "", ...PG }, "check"],
    ["padded test", { NODE_ENV: " test", ...PG }, "check"],
    ["upper DEVELOPMENT", { NODE_ENV: "DEVELOPMENT", ...PG }, "check"],
    ["development", { NODE_ENV: "development", ...PG }, "skip:unenforced-env"],
    ["test", { NODE_ENV: "test" }, "skip:unenforced-env"],
    [
      "pglite mode + postgres url",
      { NODE_ENV: "production", STEWARD_DB_MODE: "pglite", ...PG },
      "RLS_READINESS_PGLITE_WITHOUT_OVERRIDE",
    ],
    [
      "pglite memory, unset env",
      { STEWARD_PGLITE_MEMORY: "true", ...PG },
      "RLS_READINESS_PGLITE_WITHOUT_OVERRIDE",
    ],
    ["missing url", { NODE_ENV: "production", ...ROLES }, "RLS_READINESS_DATABASE_URL_REQUIRED"],
    [
      "missing a role",
      { ...PG, NODE_ENV: "production", STEWARD_MIGRATION_DATABASE_ROLE: " " },
      "RLS_READINESS_ROLES_REQUIRED",
    ],
  ];

  test("Bun, Workers and proxy decide every env identically", async () => {
    for (const [name, env, expected] of matrix) {
      const { rlsDeployment } = await createRlsDeploymentProbe()(env, {
        pgliteOverride: false,
        db: () => ({ execute: async () => [] }),
        assertReady: async () => {},
      });
      const ready = rlsDeployment ? (rlsDeployment.error ?? "check") : "skip:unenforced-env";
      let proxy = "skip:unenforced-env";
      try {
        await assertProxyRlsReady({ execute: async () => [] }, env, async () => {
          proxy = "check";
        });
      } catch (error) {
        proxy = codeOf(error);
      }
      expect({ name, proxy }).toEqual({ name, proxy: expected });
      expect({ name, ready }).toEqual({ name, ready: expected });
      expect({ name, bun: bunVerdict(env) }).toEqual({ name, bun: expected });
      expect({ name, workers: await workerVerdict(env) }).toEqual({ name, workers: expected });
    }
    resetWorkerGate();
  });

  test("only explicit development and test are unenforced", () => {
    expect(rlsReadinessEnforced({})).toBe(true);
    expect(rlsReadinessEnforced({ NODE_ENV: "prod" })).toBe(true);
    expect(rlsReadinessEnforced({ NODE_ENV: "development" })).toBe(false);
    expect(rlsReadinessEnforced({ NODE_ENV: "test" })).toBe(false);
  });

  test("the embedded override skips even with a Postgres URL in production", () => {
    const env = { NODE_ENV: "production", STEWARD_DB_MODE: "pglite", ...PG };
    expect(decideRlsReadiness(env, { pgliteOverride: true })).toEqual({
      kind: "skip",
      reason: "embedded",
    });
  });

  test("refusals carry only the code", () => {
    try {
      decideRlsReadiness({ ...PG, DATABASE_URL: "" }, { pgliteOverride: false });
      throw new Error("expected a refusal");
    } catch (error) {
      expect(error).toBeInstanceOf(RlsReadinessError);
      expect((error as Error).message).toBe("RLS_READINESS_DATABASE_URL_REQUIRED");
    }
  });

  test("the fault seam refuses outside NODE_ENV=test", () => {
    const previous = process.env.NODE_ENV;
    try {
      process.env.NODE_ENV = "production";
      expect(() => __setRlsReadinessFaultForTests("serve_before_ready")).toThrow("test-only");
    } finally {
      process.env.NODE_ENV = previous;
    }
  });
});

describe("RLS readiness gate", () => {
  const env = { NODE_ENV: "production", ...PG };
  const request = (assertReady: () => Promise<void>) => ({
    pgliteOverride: false,
    db: () => ({}) as never,
    assertReady: assertReady as never,
  });

  test("concurrent callers share one check; failure retries; success is sticky", async () => {
    const gate = createRlsReadinessGate({ maxAuthorities: 2 });
    const checks: ReturnType<typeof deferred>[] = [];
    const assertReady = () => {
      checks.push(deferred());
      return (checks.at(-1) as ReturnType<typeof deferred>).promise;
    };
    const first = gate.ensure(env, request(assertReady));
    const second = gate.ensure(env, request(assertReady));
    await Promise.resolve();
    expect(checks.length).toBe(1);
    expect(gate.status(env)).toBe("checking");
    const settled = Promise.allSettled([first, second]);
    checks[0]?.reject(new Error("RLS_DEPLOYMENT_ROLE_UNSAFE"));
    expect((await settled).map((r) => r.status)).toEqual(["rejected", "rejected"]);
    expect(gate.status(env)).toBe("unchecked");

    const retry = gate.ensure(env, request(assertReady));
    await Promise.resolve();
    checks[1]?.resolve();
    await retry;
    await gate.ensure(env, request(assertReady));
    expect(checks.length).toBe(2);
    expect(gate.status(env)).toBe("ready");
  });

  test("a new authority rechecks, and the cap is a typed refusal", async () => {
    const gate = createRlsReadinessGate({ maxAuthorities: 2 });
    let calls = 0;
    const ok = async () => {
      calls += 1;
    };
    await gate.ensure(env, request(ok));
    await gate.ensure({ ...env, DATABASE_URL: "postgresql://rls.invalid/b" }, request(ok));
    await gate.ensure({ ...env, STEWARD_APP_DATABASE_ROLE: "steward_app_2" }, request(ok)).then(
      () => {
        throw new Error("expected cap exhaustion");
      },
      (error) => expect(codeOf(error)).toBe("RLS_READINESS_AUTHORITY_CACHE_EXHAUSTED"),
    );
    expect(calls).toBe(2);
    // Held authorities keep serving after the cap is reached.
    await gate.ensure(env, request(ok));
    expect(calls).toBe(2);
  });

  test("the Workers cap of 8 surfaces the typed code", async () => {
    resetWorkerGate();
    const ok = (async () => undefined) as never;
    for (let i = 0; i < 8; i += 1) {
      await ensureWorkerRlsReady({ ...env, DATABASE_URL: `postgresql://w.invalid/${i}` }, ok);
    }
    await ensureWorkerRlsReady({ ...env, DATABASE_URL: "postgresql://w.invalid/9" }, ok).then(
      () => {
        throw new Error("expected cap exhaustion");
      },
      (error) => expect(codeOf(error)).toBe("RLS_READINESS_AUTHORITY_CACHE_EXHAUSTED"),
    );
    resetWorkerGate();
  });

  test("the Workers reset seam is refused outside NODE_ENV=test and keeps the gate", async () => {
    resetWorkerGate();
    let calls = 0;
    const ok = (async () => {
      calls += 1;
    }) as never;
    const held = { ...env, DATABASE_URL: "postgresql://w.invalid/held" };
    await ensureWorkerRlsReady(held, ok);
    expect(calls).toBe(1);
    const previous = process.env.NODE_ENV;
    try {
      for (const NODE_ENV of ["production", "development", "", undefined]) {
        if (NODE_ENV === undefined) delete process.env.NODE_ENV;
        else process.env.NODE_ENV = NODE_ENV;
        expect(() => __resetWorkerRlsReadinessForTests(() => 0)).toThrow(
          "Worker RLS readiness reset is test-only",
        );
      }
    } finally {
      if (previous === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = previous;
    }
    // The refused reset left the held authority ready: no second catalog check.
    await ensureWorkerRlsReady(held, ok);
    expect(calls).toBe(1);
    resetWorkerGate();
    await ensureWorkerRlsReady(held, ok);
    expect(calls).toBe(2);
    resetWorkerGate();
  });

  test("Workers init reuses the request gate instead of a second catalog check", () => {
    const source = readFileSync(join(apiRoot, "worker.ts"), "utf8");
    const init = source.slice(source.indexOf("async function initializeWorker"));
    expect(init.slice(0, init.indexOf("\n}\n"))).toContain("await ensureWorkerRlsReady(env);");
    expect(source.match(/assertRlsDeploymentSafety\(/g) ?? []).toHaveLength(0);
  });
});

describe("Bun startup RLS refusal", () => {
  const base = {
    PATH: process.env.PATH ?? "",
    REDIS_URL: "redis://127.0.0.1:1",
    STEWARD_JWT_SECRET: "rls-readiness-startup-test-secret-0123456789",
    PORT: "3297",
    ...PG,
  };

  function boot(env: Env, preload?: string) {
    const home = mkdtempSync(join(tmpdir(), "stwd-rls-boot-"));
    try {
      let entry = join(apiRoot, "index.ts");
      if (preload) {
        entry = join(home, "entry.ts");
        writeFileSync(
          entry,
          `${preload}\nawait import(${JSON.stringify(join(apiRoot, "index.ts"))});\n`,
        );
      }
      const child = spawnSync("bun", [entry], {
        cwd: join(apiRoot, ".."),
        env: { ...env, HOME: home } as Record<string, string>,
        encoding: "utf8",
        timeout: 60_000,
      });
      expect(child.signal).toBeNull();
      expect(child.error ?? null).toBeNull();
      return { exitCode: child.status, out: `${child.stdout}${child.stderr}` };
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  }

  test("pglite mode with a Postgres URL refuses in an unset NODE_ENV", () => {
    const res = boot({ ...base, STEWARD_DB_MODE: "pglite" });
    expect(res.exitCode).toBe(1);
    expect(res.out).toContain("RLS_READINESS_PGLITE_WITHOUT_OVERRIDE");
    expect(res.out).not.toContain("skipping Postgres migrator");
  }, 75_000);

  test("production without role expectations refuses before compose", () => {
    const res = boot({
      ...base,
      NODE_ENV: "production",
      SKIP_MIGRATIONS: "1",
      STEWARD_MIGRATION_READINESS_MODE: "drizzle",
      STEWARD_APP_DATABASE_ROLE: "",
    });
    expect(res.exitCode).toBe(1);
    expect(res.out).toContain("RLS_READINESS_ROLES_REQUIRED");
    expect(res.out).not.toContain("phase=compose");
  }, 75_000);

  test("the embedded override still skips the gate and the Postgres migrator", () => {
    const db = JSON.stringify(join(apiRoot, "../../db/src/index.ts"));
    const res = boot(
      { ...base, STEWARD_DB_MODE: "pglite" },
      `const { setPGLiteOverride } = await import(${db});\nsetPGLiteOverride({}, async () => {});`,
    );
    // The stub database then fails later; the readiness decision let it through.
    expect(res.out).toContain("PGLite mode detected");
    expect(res.out).not.toContain("RLS_READINESS_");
  }, 75_000);
});

test("probe coalesces checks, expires success after 5s and failure after 1s per authority", async () => {
  let now = 0;
  const probe = createRlsDeploymentProbe(() => now);
  let calls = 0;
  const request = {
    pgliteOverride: false,
    db: () => ({ execute: async () => [] }),
    assertReady: async () => {
      if (++calls === 2) throw new Error("private URL and SQL");
    },
  };
  await Promise.all([probe(PG, request), probe(PG, request)]);
  now = 4999;
  expect(await probe(PG, request)).toEqual({ rlsDeployment: { ok: true } });
  expect(calls).toBe(1);
  now = 5000;
  expect(await probe(PG, request)).toEqual({
    rlsDeployment: { ok: false, error: "RLS_READINESS_CHECK_FAILED" },
  });
  now = 5999;
  expect(await probe({ ...PG, STEWARD_APP_DATABASE_ROLE: "other" }, request)).toEqual({
    rlsDeployment: { ok: true },
  });
  expect((await probe(PG, request)).rlsDeployment?.ok).toBe(false);
  expect(calls).toBe(3);
  now = 6000;
  expect(await probe(PG, request)).toEqual({ rlsDeployment: { ok: true } });
  expect(calls).toBe(4);
});

test("bounded retention re-sets an existing key at capacity without evicting others", () => {
  const map = new Map<string, number>();
  for (let i = 0; i < 8; i++) retainBounded(map, `k${i}`, i, 8);
  retainBounded(map, "k3", 33, 8);
  expect(map.size).toBe(8);
  expect([...map.keys()]).toEqual(["k0", "k1", "k2", "k4", "k5", "k6", "k7", "k3"]);
  expect(map.get("k3")).toBe(33);
  // Only a new key at capacity evicts, and it evicts the oldest entry.
  retainBounded(map, "k8", 8, 8);
  expect(map.has("k0")).toBe(false);
  expect(map.size).toBe(8);
});

test("Worker catalog retries reject until failure expiry and never cache success", async () => {
  let now = 0;
  const check = createRlsCatalogCache(0, () => now);
  let calls = 0;
  const verify = async () => {
    if (++calls === 1) throw new Error("private");
  };
  await expect(check("a", verify)).rejects.toThrow("RLS_READINESS_CHECK_FAILED");
  now = 999;
  await expect(check("a", verify)).rejects.toThrow("RLS_READINESS_CHECK_FAILED");
  expect(calls).toBe(1);
  now = 1000;
  await check("a", verify);
  await check("a", verify);
  expect(calls).toBe(3);
});

test("only fixed RLS codes survive diagnostics and public failure mapping", () => {
  for (const code of RLS_READINESS_CODES) {
    expect(redactedThrownDiagnostics(new RlsReadinessError(code))).toEqual({
      errorClass: "Error",
      errorCode: code,
    });
  }
  for (const code of ["RLS_DEPLOYMENT_SECRET", "RLS_READINESS_SECRET"]) {
    expect(redactedThrownDiagnostics({ code }).errorCode).toBeNull();
  }
  for (const value of [
    { code: "ETIMEDOUT" },
    {
      get code() {
        throw new Error("secret");
      },
    },
    null,
  ]) {
    expect(rlsFailureCode(value)).toBe("RLS_READINESS_CHECK_FAILED");
  }
});
