import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { resolveEnabledPlugins, UnknownPluginError } from "../../../api/src/plugin-config";
import { assertRlsDeploymentSafety } from "../../../db/src/rls-deployment-safety";
import { decideRlsReadiness } from "../../../db/src/rls-readiness";
import { ApiError, StewardApiClient } from "../api";
import { auditKeyReused, otherSecretForms, validateAuditHmacEnv } from "../audit-hmac";
import { runDoctor } from "../doctor";
import { describeSecret } from "../format";
import { runInit } from "../init";
import {
  checkIdentityRotation,
  INSTITUTIONAL_ENV_KEYS,
  revocationRequiresRedisFor,
} from "../institutional";
import { checkRlsDeploymentConfig } from "../rls-config";

// runDoctor deliberately lets the real process env override the .env file
// ({ ...parseEnv(envPath), ...process.env }). These tests assert on exact
// file-driven values ("missing", "present (64 bytes)"), so any ambient
// secret var — e.g. CI's STEWARD_MASTER_PASSWORD / STEWARD_AUDIT_HMAC_KEY
// step env — would override the fixture and break them. Scrub the
// doctor-read vars for the duration of this file and restore them after so
// sibling files in the same process see the original env.
const deployment = {
  STEWARD_APP_DATABASE_ROLE: "steward_app",
  STEWARD_PLATFORM_DATABASE_ROLE: "platform",
  STEWARD_BOOTSTRAP_DATABASE_ROLE: "bootstrap",
  STEWARD_MIGRATION_DATABASE_ROLE: "migration",
  SKIP_MIGRATIONS: "1",
  STEWARD_MIGRATION_READINESS_MODE: "drizzle",
};
const DOCTOR_ENV_KEYS = [
  ...Object.keys(deployment),
  "STEWARD_READY_PROBE_TOKEN",
  "STEWARD_PLUGINS",
  "STEWARD_PGLITE_MEMORY",
  "STEWARD_DB_MODE",
  "DATABASE_URL",
  "STEWARD_MASTER_PASSWORD",
  "STEWARD_JWT_SECRET",
  "STEWARD_EMAIL_CODE_SECRET",
  "STEWARD_EXECUTION_AUTH_SECRET",
  "STEWARD_KDF_SALT",
  "STEWARD_AUDIT_HMAC_KEY",
  "STEWARD_AUDIT_HMAC_KEYS",
  "STEWARD_AUDIT_HMAC_ACTIVE_KID",
  "STEWARD_AUDIT_SIGNING_KEY",
  "STEWARD_PLATFORM_KEY_SCOPES",
  "STEWARD_PROXY_REQUEST_SIGNING_SECRETS",
] as const;
const savedDoctorEnv = new Map<string, string | undefined>();
beforeAll(() => {
  for (const key of DOCTOR_ENV_KEYS) {
    savedDoctorEnv.set(key, process.env[key]);
    delete process.env[key];
  }
});
afterAll(() => {
  for (const key of DOCTOR_ENV_KEYS) {
    const value = savedDoctorEnv.get(key);
    if (value === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = value;
    }
  }
});

// A fake API client that never touches the network. runDoctor only calls
// `.request`; give it a harmless stub so the checks resolve deterministically.
function stubApi(): StewardApiClient {
  return {
    baseUrl: "http://stub.local",
    request: async (_method: string, path: string) => {
      if (path === "/ready") {
        return {
          checks: {
            migrations: { ok: true, detail: { expected: "journal-tip" } },
            redis: { ok: true },
            proxyClock: { ok: true, detail: { clockSkewMs: 2 } },
            database: {
              ok: true,
              detail: { clockSkewMs: 1, serverTime: new Date().toISOString() },
            },
          },
        };
      }
      if (path === "/audit/integrity") {
        return {
          valid: true,
          chainValid: true,
          checkpointPresent: true,
          checkpointValid: true,
          checkpointAtHead: true,
          checkpointSeq: 4,
          chainHeadSeq: 4,
          governedRoutes: {
            ok: true,
            detail: { governedRoutes: 1, nullOperationRoutes: 0, dualModeRoutes: 0 },
          },
        };
      }
      return { ok: true };
    },
  } as unknown as StewardApiClient;
}

/** Long contiguous fragments whose accidental appearance in static output is negligible. */
function substringsOf(value: string, min = 12): string[] {
  const out: string[] = [];
  for (let len = min; len <= value.length; len++) {
    for (let i = 0; i + len <= value.length; i++) out.push(value.slice(i, i + len));
  }
  return out;
}

describe("describeSecret", () => {
  test("reports missing for empty/undefined and never emits value substrings", () => {
    expect(describeSecret(undefined)).toBe("missing");
    expect(describeSecret("")).toBe("missing");
    const secret = randomBytes(32).toString("hex");
    const desc = describeSecret(secret);
    expect(desc).toBe("present (64 bytes)");
    // No 4+ char substring of the secret may appear in the description.
    for (const sub of [secret.slice(0, 6), secret.slice(-6), secret.slice(10, 20)]) {
      expect(desc.includes(sub)).toBe(false);
    }
  });
});

describe("steward doctor secret redaction", () => {
  test("strict preflight requires an explicit operator-recovery scope or wildcard", async () => {
    const dir = mkdtempSync(join(tmpdir(), "steward-doctor-"));
    try {
      const envPath = join(dir, ".env");
      writeFileSync(
        envPath,
        'STEWARD_PLATFORM_KEY_SCOPES={"key-hash":["platform:tenant:create"]}\n',
      );
      const denied = await runDoctor({ envPath, api: stubApi(), strict: true });
      expect(
        denied.checks.find((check) => check.name === "strict:operator-recovery-scope")?.ok,
      ).toBe(false);

      writeFileSync(
        envPath,
        'STEWARD_PLATFORM_KEY_SCOPES={"key-hash":["platform:tenant:create","platform:trade:operator"]}\n',
      );
      const allowed = await runDoctor({ envPath, api: stubApi(), strict: true });
      expect(
        allowed.checks.find((check) => check.name === "strict:operator-recovery-scope")?.ok,
      ).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("no long fragment of any secret appears in pretty or JSON output", async () => {
    const dir = mkdtempSync(join(tmpdir(), "steward-doctor-"));
    try {
      // Realistic high-entropy secrets (random hex), so accidental overlaps with
      // field names / static detail strings don't create false positives.
      const secrets: Record<string, string> = {
        STEWARD_MASTER_PASSWORD: randomBytes(32).toString("hex"),
        STEWARD_JWT_SECRET: randomBytes(32).toString("hex"),
        STEWARD_EXECUTION_AUTH_SECRET: `v1:${randomBytes(32).toString("hex")}`,
        STEWARD_KDF_SALT: randomBytes(32).toString("hex"),
        STEWARD_AUDIT_HMAC_KEY: randomBytes(32).toString("hex"),
        STEWARD_AUDIT_SIGNING_KEY: randomBytes(32).toString("hex"),
      };
      const pgPassword = randomBytes(24).toString("hex");
      const databaseUrl = `postgresql://steward:${pgPassword}@postgres:5432/steward`;

      const envPath = join(dir, ".env");
      writeFileSync(
        envPath,
        [
          `DATABASE_URL=${databaseUrl}`,
          ...Object.entries(secrets).map(([k, v]) => `${k}=${v}`),
        ].join("\n") + "\n",
      );

      const result = await runDoctor({ envPath, api: stubApi() });

      const pretty = result.checks.map((c) => `${c.name} ${c.ok} ${c.detail}`).join("\n");
      const jsonOut = JSON.stringify(result);

      const secretValues = [...Object.values(secrets), pgPassword];
      for (const value of secretValues) {
        for (const sub of substringsOf(value)) {
          expect(pretty.includes(sub)).toBe(false);
          expect(jsonOut.includes(sub)).toBe(false);
        }
      }

      // Sanity: the checks still report presence + byte length.
      const master = result.checks.find((c) => c.name === "env:STEWARD_MASTER_PASSWORD");
      expect(master?.ok).toBe(true);
      expect(master?.detail).toBe("present (64 bytes)");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("reports missing required secrets without leaking the ones present", async () => {
    const dir = mkdtempSync(join(tmpdir(), "steward-doctor-"));
    try {
      const present = randomBytes(32).toString("hex");
      const envPath = join(dir, ".env");
      // Only one required secret present; the rest missing.
      writeFileSync(envPath, `STEWARD_MASTER_PASSWORD=${present}\n`);

      const result = await runDoctor({ envPath, api: stubApi() });
      const jsonOut = JSON.stringify(result);

      const jwt = result.checks.find((c) => c.name === "env:STEWARD_JWT_SECRET");
      expect(jwt?.ok).toBe(false);
      expect(jwt?.detail).toBe("missing");

      for (const sub of substringsOf(present)) {
        expect(jsonOut.includes(sub)).toBe(false);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("provider-authority governed-route prerequisites (strict)", () => {
  test("passes when exec-auth + audit signing keys present", async () => {
    const dir = mkdtempSync(join(tmpdir(), "steward-doctor-"));
    try {
      const envPath = join(dir, ".env");
      const full: Record<string, string> = {
        DATABASE_URL: "postgresql://steward:pw@postgres:5432/steward",
        STEWARD_MASTER_PASSWORD: randomBytes(32).toString("hex"),
        STEWARD_JWT_SECRET: randomBytes(32).toString("hex"),
        STEWARD_EXECUTION_AUTH_SECRET: `v1:${randomBytes(32).toString("hex")}`,
        STEWARD_KDF_SALT: randomBytes(32).toString("hex"),
        STEWARD_AUDIT_HMAC_KEY: randomBytes(32).toString("hex"),
        STEWARD_AUDIT_SIGNING_KEY: randomBytes(32).toString("hex"),
      };
      writeFileSync(
        envPath,
        `${Object.entries(full)
          .map(([k, v]) => `${k}=${v}`)
          .join("\n")}\n`,
      );
      const ok = await runDoctor({ envPath, strict: true, api: stubApi() });
      const gate = ok.checks.find((c) => c.name === "strict:governed-route-prerequisites");
      expect(gate?.ok).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("fails closed when the governed-execution exec-auth secret is absent", async () => {
    const dir = mkdtempSync(join(tmpdir(), "steward-doctor-"));
    try {
      const envPath = join(dir, ".env");
      writeFileSync(
        envPath,
        [
          "DATABASE_URL=postgresql://steward:pw@postgres:5432/steward",
          `STEWARD_MASTER_PASSWORD=${randomBytes(32).toString("hex")}`,
          `STEWARD_JWT_SECRET=${randomBytes(32).toString("hex")}`,
          `STEWARD_KDF_SALT=${randomBytes(32).toString("hex")}`,
          `STEWARD_AUDIT_HMAC_KEY=${randomBytes(32).toString("hex")}`,
          `STEWARD_AUDIT_SIGNING_KEY=${randomBytes(32).toString("hex")}`,
        ].join("\n") + "\n",
      );
      const res = await runDoctor({ envPath, strict: true, api: stubApi() });
      const gate = res.checks.find((c) => c.name === "strict:governed-route-prerequisites");
      expect(gate?.ok).toBe(false);
      const req = res.checks.find((c) => c.name === "env:STEWARD_EXECUTION_AUTH_SECRET");
      expect(req?.ok).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("RLS deployment configuration", () => {
  const valid = {
    ...deployment,
    DATABASE_URL: "postgres://localhost/steward",
    NODE_ENV: "production",
  };
  for (const NODE_ENV of ["development", "test", undefined, "", "staging", "production"]) {
    test(`matches Bun startup for NODE_ENV=${JSON.stringify(NODE_ENV)}`, async () => {
      const env = { ...valid, NODE_ENV };
      const skipped = NODE_ENV === "development" || NODE_ENV === "test";
      expect((await checkRlsDeploymentConfig(env)).ok).toBe(true);
      for (const patch of [
        { STEWARD_DB_MODE: "pglite" },
        { STEWARD_PGLITE_MEMORY: "true" },
        { DATABASE_URL: " " },
        ...Object.keys(deployment)
          .filter((k) => k.endsWith("_ROLE"))
          .map((k) => ({ [k]: " " })),
      ]) {
        const input = { ...env, ...patch };
        const startup = () => decideRlsReadiness(input, { pgliteOverride: false });
        if (skipped) expect(startup().kind).toBe("skip");
        else expect(startup).toThrow();
        expect((await checkRlsDeploymentConfig(input)).ok).toBe(skipped);
      }
      expect((await checkRlsDeploymentConfig({ ...env, SKIP_MIGRATIONS: "0" })).ok).toBe(skipped);
      expect((await checkRlsDeploymentConfig({ ...env, SKIP_MIGRATIONS: "true" })).ok).toBe(true);
      expect(
        (await checkRlsDeploymentConfig({ ...env, STEWARD_MIGRATION_READINESS_MODE: "" })).ok,
      ).toBe(NODE_ENV !== "production");
    });
  }

  test("role syntax follows the catalog guard, without executing SQL", async () => {
    const db = {
      execute: async () => {
        throw new Error("catalog reached");
      },
    };
    for (const key of Object.keys(deployment).filter((k) => k.endsWith("_ROLE"))) {
      for (const role of ["_Admin$-9", "x".repeat(63), "x".repeat(64), "0app", "app.role", "a b"]) {
        const env = { ...valid, [key]: role };
        const decision = decideRlsReadiness(env, { pgliteOverride: false });
        if (decision.kind !== "check") throw new Error("expected role checks");
        const result = await checkRlsDeploymentConfig(env);
        await expect(assertRlsDeploymentSafety(db, decision.roles)).rejects.toThrow(
          result.ok ? "catalog reached" : "RLS_DEPLOYMENT_ROLE_EXPECTATION_INVALID",
        );
      }
    }
    expect(
      (await checkRlsDeploymentConfig({ ...valid, STEWARD_APP_DATABASE_ROLE: " platform " })).ok,
    ).toBe(false);
  });

  test("fails closed for unavailable policy and invalid migration contracts", async () => {
    const unavailable = await checkRlsDeploymentConfig(valid, async () => {
      throw new Error("private sentinel");
    });
    expect(unavailable.ok).toBe(false);
    expect(unavailable.detail).not.toContain("private sentinel");
    expect(unavailable.detail).toContain("bun run build");
    const configFailure = {
      name: "rls:deployment-config",
      ok: false,
      detail:
        "Check STEWARD_MIGRATION_READINESS_MODE (drizzle or steward-owned) and, for steward-owned, STEWARD_CORE_REPAIR_EXPECTED_SCHEMA (public or steward)",
    };
    const owned = { ...valid, STEWARD_MIGRATION_READINESS_MODE: "steward-owned" };
    expect(await checkRlsDeploymentConfig(owned)).toEqual(configFailure);
    expect(
      await checkRlsDeploymentConfig({ ...valid, STEWARD_MIGRATION_READINESS_MODE: "unknown" }),
    ).toEqual(configFailure);
    const withSchema = { ...owned, STEWARD_CORE_REPAIR_EXPECTED_SCHEMA: "public" };
    expect((await checkRlsDeploymentConfig(withSchema)).ok).toBe(true);
    expect(
      await checkRlsDeploymentConfig({ ...withSchema, STEWARD_PLUGINS: "capabilities" }),
    ).toEqual({
      name: "rls:deployment-config",
      ok: false,
      detail: "steward-owned migration readiness is incompatible with the enabled plugins",
    });
  });

  for (const NODE_ENV of ["development", "test", "production"]) {
    test(`rejects unknown plugins like startup in ${NODE_ENV}`, async () => {
      const env = { ...valid, NODE_ENV, STEWARD_PLUGINS: "trading,bogus" };
      expect(decideRlsReadiness(env, { pgliteOverride: false }).kind).toBe(
        NODE_ENV === "production" ? "check" : "skip",
      );
      expect(() => resolveEnabledPlugins(env)).toThrow(UnknownPluginError);
      expect(await checkRlsDeploymentConfig(env)).toEqual({
        name: "rls:deployment-config",
        ok: false,
        detail: "Check STEWARD_PLUGINS for unknown or invalid plugin names",
      });
    });
  }
});

describe("operator-integrity diagnostics", () => {
  test("only strict token-backed /ready probes report RLS codes, including on 503", async () => {
    const code = "RLS_DEPLOYMENT_ROLE_EXPECTATION_INVALID";
    const token = randomBytes(24).toString("hex");
    for (const status of [200, 503]) {
      for (const authorized of [false, true]) {
        const sent: string[] = [];
        const api = new StewardApiClient({
          baseUrl: "https://api.example.test",
          fetchImpl: (async (url, init) => {
            if (new Headers(init?.headers).get("X-Steward-Probe-Token") === token)
              sent.push(String(url));
            if (!String(url).endsWith("/ready")) return Response.json({ ok: true });
            return Response.json(
              { checks: { rlsDeployment: { ok: false, error: code, detail: "private sentinel" } } },
              { status },
            );
          }) as typeof fetch,
        });
        if (authorized) process.env.STEWARD_READY_PROBE_TOKEN = token;
        try {
          const result = await runDoctor({ strict: true, envPath: "/dev/null", api });
          expect(sent).toEqual(authorized ? ["https://api.example.test/ready"] : []);
          expect(result.checks.find((c) => c.name === "ops:rls-deployment")).toMatchObject({
            ok: false,
            detail: authorized ? code : "RLS deployment not ready",
          });
          expect(JSON.stringify(result)).not.toContain("private sentinel");
          expect(JSON.stringify(result)).not.toContain(token);
          if (!authorized) expect(JSON.stringify(result)).not.toContain(code);
        } finally {
          delete process.env.STEWARD_READY_PROBE_TOKEN;
        }
      }
    }
  });

  test("public RLS verdicts need no error field and an older server may omit the check", async () => {
    for (const ok of [true, false, undefined]) {
      const api = stubApi();
      const original = api.request.bind(api);
      api.request = async <T>(method: string, path: string) => {
        const response = await original<T>(method, path);
        if (path === "/ready" && ok !== undefined) {
          Object.assign((response as { checks: object }).checks, { rlsDeployment: { ok } });
        }
        return response;
      };
      const result = await runDoctor({ api, strict: true, envPath: "/dev/null" });
      const check = result.checks.find((c) => c.name === "ops:rls-deployment");
      expect(check?.ok).toBe(ok);
      if (ok === false) expect(check?.detail).toBe("RLS deployment not ready");
    }
  });

  test("preserves structured readiness diagnostics from an HTTP 503", async () => {
    const api = {
      baseUrl: "http://stub.local",
      request: async (_method: string, path: string) => {
        if (path === "/health") return { ok: true };
        if (path === "/ready") {
          throw new ApiError("not ready", 503, {
            status: "not_ready",
            checks: {
              migrations: { ok: false, detail: { expected: "0085", actual: "0084" } },
              redis: { ok: false, required: false },
              proxyClock: { ok: false, required: false },
              database: {
                ok: true,
                detail: { clockSkewMs: 0, serverTime: new Date().toISOString() },
              },
            },
          });
        }
        return { valid: true, governedRoutes: { ok: true } };
      },
    } as unknown as StewardApiClient;
    const result = await runDoctor({ strict: true, api });
    expect(result.checks.find((check) => check.name === "api:/ready")?.ok).toBe(false);
    expect(result.checks.find((check) => check.name === "ops:migration-tip")?.ok).toBe(false);
    expect(result.checks.find((check) => check.name === "ops:redis-reachability")?.ok).toBe(true);
    expect(result.checks.find((check) => check.name === "ops:proxy-clock-skew")?.ok).toBe(true);
  });

  test("strict mode reports that tenant-key auth cannot satisfy the audit MFA gate", async () => {
    const api = {
      baseUrl: "http://stub.local",
      request: async (_method: string, path: string) => {
        if (path === "/health") return { ok: true };
        if (path === "/ready") return stubApi().request("GET", path);
        throw new ApiError("Owner/admin session with recent MFA required", 403, {
          error: "Owner/admin session with recent MFA required",
        });
      },
    } as unknown as StewardApiClient;
    const result = await runDoctor({ strict: true, api });
    const check = result.checks.find((entry) => entry.name === "ops:audit-checkpoint-integrity");
    expect(check?.ok).toBe(false);
    expect(check?.detail).toContain("recent MFA");
  });

  test("the real --strict CLI exits nonzero when any gate fails", () => {
    const result = spawnSync(
      process.execPath,
      ["packages/cli/src/index.ts", "doctor", "--strict", "--json", "--env", "/dev/null"],
      {
        cwd: resolve(import.meta.dir, "../../../.."),
        env: {
          ...process.env,
          STEWARD_API_URL: "http://127.0.0.1:1",
          STEWARD_API_TOKEN: "",
          STEWARD_TOKEN: "",
          STEWARD_TENANT_KEY: "",
        },
        encoding: "utf8",
        timeout: 10_000,
      },
    );
    expect(result.status).toBe(1);
    expect(JSON.parse(result.stdout).ok).toBe(false);
  });

  test("strict mode fails closed for every unavailable or failed operational check", async () => {
    const api = {
      baseUrl: "http://stub.local",
      request: async (_method: string, path: string) => {
        if (path === "/ready") {
          return {
            checks: {
              migrations: { ok: false, detail: { expected: "0084", actual: "0083" } },
              redis: { ok: false, error: "unreachable" },
              proxyClock: { ok: false, detail: { clockSkewMs: 60_000 } },
              database: {
                ok: false,
                detail: { clockSkewMs: 60_000, serverTime: new Date().toISOString() },
              },
            },
          };
        }
        if (path === "/audit/integrity") {
          return {
            valid: false,
            chainValid: true,
            checkpointPresent: true,
            checkpointValid: true,
            checkpointAtHead: false,
            governedRoutes: { ok: false, detail: { nullOperationRoutes: 1 } },
          };
        }
        return { ok: true };
      },
    } as unknown as StewardApiClient;
    const result = await runDoctor({ strict: true, api });
    for (const name of [
      "ops:migration-tip",
      "ops:redis-reachability",
      "ops:governed-route-inventory",
      "ops:proxy-clock-skew",
      "ops:api-database-clock-skew",
      "ops:audit-checkpoint-integrity",
    ]) {
      expect(result.checks.find((check) => check.name === name)?.ok).toBe(false);
    }
    expect(result.ok).toBe(false);
  });
});

// ─── steward doctor --institutional ────────────────────────────────────────

describe("steward doctor --institutional", () => {
  const scrubbed = new Map<string, string | undefined>();
  beforeAll(() => {
    const keys = new Set<string>([...INSTITUTIONAL_ENV_KEYS, ...DOCTOR_ENV_KEYS]);
    for (const key of Object.keys(process.env)) {
      if (/^(STEWARD_EVM_RPC_URL_|SIWE_RPC_)/.test(key)) keys.add(key);
    }
    for (const key of keys) {
      scrubbed.set(key, process.env[key]);
      delete process.env[key];
    }
  });
  afterAll(() => {
    for (const [key, value] of scrubbed) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });

  function strongSecret(): string {
    return randomBytes(32).toString("base64url");
  }

  const legacyPem = generateKeyPairSync("rsa", { modulusLength: 2048 })
    .privateKey.export({ format: "pem", type: "pkcs8" })
    .toString()
    .replaceAll("\n", "\\n");

  function goodEnv(): Record<string, string> {
    return {
      ...deployment,
      NODE_ENV: "production",
      DATABASE_URL: "postgresql://steward_app:pw@postgres:5432/steward?sslmode=verify-full",
      STEWARD_MASTER_PASSWORD: strongSecret(),
      STEWARD_JWT_SECRET: strongSecret(),
      STEWARD_EMAIL_CODE_SECRET: strongSecret(),
      STEWARD_EXECUTION_AUTH_SECRET: strongSecret(),
      STEWARD_KDF_SALT: randomBytes(16).toString("hex"),
      STEWARD_AUDIT_HMAC_KEY: strongSecret(),
      STEWARD_AUDIT_SIGNING_KEY: randomBytes(32).toString("hex"),
      APP_URL: "https://wallet.institution.test",
      PASSKEY_ORIGIN: "https://wallet.institution.test",
      PASSKEY_ALLOWED_ORIGINS: "https://wallet.institution.test,https://ops.institution.test",
      STEWARD_INSTITUTIONAL_JWT_ALG: "RS256",
      STEWARD_IDENTITY_JWT_ALG: "RS256",
      STEWARD_IDENTITY_JWT_PRIVATE_KEY: legacyPem,
      STEWARD_IDENTITY_JWT_KID: "2026-01",
      STEWARD_IDENTITY_JWT_ISSUER: "https://steward.institution.test",
      STEWARD_IDENTITY_JWT_AUDIENCE: "institution-api",
      STEWARD_REPLICA_COUNT: "3",
      REDIS_URL: "rediss://redis.internal:6380",
      RPC_URL: "https://eth.rpc.institution.test",
      STEWARD_EVM_RPC_URL_8453: "https://base.rpc.institution.test",
    };
  }

  function without(env: Record<string, string>, ...keys: string[]): Record<string, string> {
    const copy = { ...env };
    for (const key of keys) delete copy[key];
    return copy;
  }

  function writeEnv(dir: string, env: Record<string, string>): string {
    const envPath = join(dir, ".env");
    const body = Object.entries(env)
      .map(([key, value]) => `${key}=${value}`)
      .join("\n");
    writeFileSync(envPath, `${body}\n`);
    return envPath;
  }

  async function run(env: Record<string, string>, extra: { strict?: boolean } = {}) {
    const dir = mkdtempSync(join(tmpdir(), "steward-doctor-inst-"));
    try {
      const envPath = writeEnv(dir, env);
      let apiCalls = 0;
      const api = {
        baseUrl: "http://stub.local",
        request: async (method: string, path: string) => {
          apiCalls += 1;
          return stubApi().request(method, path);
        },
      } as unknown as StewardApiClient;
      const result = await runDoctor({ envPath, api, institutional: true, ...extra });
      return { ...result, apiCalls };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  type Check = { name: string; ok: boolean; detail: string; warning?: boolean };
  function check(result: { checks: Check[] }, name: string): Check {
    const found = result.checks.find((entry) => entry.name === name);
    if (!found) throw new Error(`missing check ${name}`);
    return found;
  }
  async function okOf(env: Record<string, string>, name: string): Promise<boolean> {
    return check(await run(env), name).ok;
  }

  test("a fully hardened RS256 env passes every check without contacting the API", async () => {
    const result = await run(goodEnv());
    expect(result.checks.filter((entry) => !entry.ok).map((entry) => entry.name)).toEqual([]);
    expect(result.ok).toBe(true);
    expect(result.apiCalls).toBe(0);
  });

  test("--institutional --strict also runs the live probes", async () => {
    const result = await run(goodEnv(), { strict: true });
    expect(result.apiCalls).toBeGreaterThan(0);
    expect(result.checks.some((entry) => entry.name === "api:/ready")).toBe(true);
  });

  test("a hardened HS256 single-replica env passes", async () => {
    const env = without(goodEnv(), "STEWARD_IDENTITY_JWT_ALG", "STEWARD_IDENTITY_JWT_PRIVATE_KEY");
    env.STEWARD_INSTITUTIONAL_JWT_ALG = "HS256";
    env.STEWARD_REPLICA_COUNT = "1";
    const result = await run(env);
    expect(result.checks.filter((entry) => !entry.ok).map((entry) => entry.name)).toEqual([]);
  });

  test("init output and the institutional example pass the production RLS preflight", async () => {
    const dir = mkdtempSync(join(tmpdir(), "steward-doctor-init-"));
    try {
      const envPath = join(dir, ".env");
      runInit({ envPath });
      const base = await runDoctor({ envPath, api: stubApi() });
      expect(check(base, "rls:deployment-config").ok).toBe(true);
      const example = await runDoctor({
        envPath: resolve(
          import.meta.dir,
          "../../../../deploy/institutional/.env.institutional.example",
        ),
        institutional: true,
        api: stubApi(),
      });
      expect(check(example, "rls:deployment-config").ok).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("PGlite flags with Postgres fail every production profile", async () => {
    const flags: Record<string, string>[] = [
      { STEWARD_DB_MODE: "pglite" },
      { STEWARD_PGLITE_MEMORY: "true" },
    ];
    for (const flag of flags) {
      const dir = mkdtempSync(join(tmpdir(), "steward-doctor-rls-"));
      try {
        const envPath = writeEnv(dir, { ...goodEnv(), ...flag });
        for (const institutional of [true, false]) {
          for (const strict of [true, false]) {
            const result = await runDoctor({ envPath, institutional, strict, api: stubApi() });
            expect(check(result, "rls:deployment-config").ok).toBe(false);
            expect(result.ok).toBe(false);
          }
        }
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  test("requires NODE_ENV=production and rejects dev overrides", async () => {
    expect(await okOf({ ...goodEnv(), NODE_ENV: "staging" }, "institutional:node-env")).toBe(false);
    expect(await okOf(without(goodEnv(), "NODE_ENV"), "institutional:node-env")).toBe(false);
    for (const flag of [
      "STEWARD_ALLOW_DEV_SECRETS",
      "STEWARD_PROXY_DEV_MODE",
      "STEWARD_EMBEDDED",
    ]) {
      const result = await run({ ...goodEnv(), [flag]: "true" });
      expect(check(result, "institutional:no-dev-overrides").ok).toBe(false);
      expect(result.ok).toBe(false);
    }
  });

  test("refuses PGlite, non-Postgres URLs, and in-memory stores", async () => {
    for (const override of <Record<string, string>[]>[
      { STEWARD_DB_MODE: "pglite" },
      { STEWARD_PGLITE_MEMORY: "true" },
      { STEWARD_PGLITE_PATH: "/data/pglite" },
    ]) {
      expect(await okOf({ ...goodEnv(), ...override }, "institutional:no-pglite")).toBe(false);
    }
    expect(
      await okOf({ ...goodEnv(), DATABASE_URL: "file:./steward.db" }, "institutional:postgres"),
    ).toBe(false);
    expect(await okOf(without(goodEnv(), "DATABASE_URL"), "institutional:postgres")).toBe(false);
    expect(
      await okOf(
        { ...goodEnv(), STEWARD_ALLOW_MEMORY_AUTH_STORES: "true" },
        "institutional:no-memory-stores",
      ),
    ).toBe(false);
  });

  test("flags unverified database transport as a warning", async () => {
    const result = await run({
      ...goodEnv(),
      DATABASE_URL: "postgresql://steward_app:pw@db.internal:5432/steward",
    });
    const tls = check(result, "institutional:database-tls");
    expect(tls.ok).toBe(true);
    expect(tls.warning).toBe(true);
  });

  test("rejects weak, placeholder, short, and reused master keys without echoing them", async () => {
    const weak = [
      "changeme-changeme-changeme-changeme",
      "a".repeat(64),
      "abcdabcdabcdabcdabcdabcdabcdabcdabcd",
      "short-but-random-Q7x",
      "your-master-password-goes-here-please-1234",
    ];
    for (const value of weak) {
      const result = await run({ ...goodEnv(), STEWARD_MASTER_PASSWORD: value });
      expect(check(result, "institutional:master-key-strength").ok).toBe(false);
      expect(JSON.stringify(result).includes(value)).toBe(false);
    }
    const env = goodEnv();
    env.STEWARD_JWT_SECRET = env.STEWARD_MASTER_PASSWORD ?? "";
    expect(await okOf(env, "institutional:master-key-distinct")).toBe(false);
  });

  test("never prints any fragment of a strong secret", async () => {
    const env = goodEnv();
    const serialized = JSON.stringify(await run(env));
    for (const key of ["STEWARD_MASTER_PASSWORD", "STEWARD_JWT_SECRET"]) {
      for (const fragment of substringsOf(env[key] ?? "", 12)) {
        expect(serialized.includes(fragment)).toBe(false);
      }
    }
  });

  test("refuses wildcard, http, loopback, path-bearing, and missing origins", async () => {
    for (const override of <Record<string, string>[]>[
      { PASSKEY_ALLOWED_ORIGINS: "*" },
      { PASSKEY_ALLOWED_ORIGINS: "https://*.institution.test" },
      { PASSKEY_ALLOWED_ORIGINS: "http://wallet.institution.test" },
      { PASSKEY_ALLOWED_ORIGINS: "https://localhost:3000" },
      { PASSKEY_ALLOWED_ORIGINS: "https://wallet.institution.test/login" },
      { STEWARD_PROXY_CORS_ORIGINS: "*" },
      { APP_URL: "http://wallet.institution.test" },
    ]) {
      expect(await okOf({ ...goodEnv(), ...override }, "institutional:explicit-origins")).toBe(
        false,
      );
    }
    expect(
      await okOf(
        without(goodEnv(), "PASSKEY_ALLOWED_ORIGINS", "PASSKEY_ORIGIN"),
        "institutional:explicit-origins",
      ),
    ).toBe(false);
  });

  test("requires a pinned JWT algorithm with matching key material", async () => {
    for (const alg of ["", "none", "ES256", "HS512", "rs256"]) {
      expect(
        await okOf(
          { ...goodEnv(), STEWARD_INSTITUTIONAL_JWT_ALG: alg },
          "institutional:jwt-algorithm",
        ),
      ).toBe(false);
    }
    expect(
      await okOf(
        { ...goodEnv(), STEWARD_IDENTITY_JWT_ALG: "ES256" },
        "institutional:jwt-algorithm",
      ),
    ).toBe(false);
    expect(
      await okOf(without(goodEnv(), "STEWARD_IDENTITY_JWT_KID"), "institutional:jwt-algorithm"),
    ).toBe(false);
    expect(
      await okOf(
        without(goodEnv(), "STEWARD_IDENTITY_JWT_PRIVATE_KEY"),
        "institutional:jwt-algorithm",
      ),
    ).toBe(false);
    const hsWeak = {
      ...goodEnv(),
      STEWARD_INSTITUTIONAL_JWT_ALG: "HS256",
      STEWARD_JWT_SECRET: "x".repeat(40),
    };
    expect(await okOf(hsWeak, "institutional:jwt-algorithm")).toBe(false);
  });

  test("distinguishes a missing validator from invalid configuration", async () => {
    const checks = await checkIdentityRotation(goodEnv(), async () => {
      throw new Error("private module path");
    });
    expect(checks[0]).toEqual({
      name: "institutional:identity-keyring",
      ok: false,
      detail: "Cannot load the identity validator; run doctor from a Steward checkout",
    });
  });

  test("validates legacy identity signing and previous key material without disclosure", async () => {
    for (const key of [
      "STEWARD_IDENTITY_JWT_PRIVATE_KEY",
      "STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS",
    ]) {
      const result = await run({ ...goodEnv(), [key]: "malformed-private-input" });
      expect(result.ok).toBe(false);
      expect(check(result, "institutional:identity-keyring").ok).toBe(false);
      expect(JSON.stringify(result)).not.toContain("malformed-private-input");
    }
  });

  test("warns while draining previous keys under HS256 but still requires a signer for RS256", async () => {
    const env = without(goodEnv(), "STEWARD_IDENTITY_JWT_PRIVATE_KEY", "STEWARD_IDENTITY_JWT_KID");
    const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    env.STEWARD_IDENTITY_JWT_PREVIOUS_PUBLIC_KEYS = JSON.stringify([
      publicKey.export({ format: "jwk" }),
    ]);
    const drain = await run({ ...env, STEWARD_INSTITUTIONAL_JWT_ALG: "HS256" });
    expect(drain.ok).toBe(true);
    expect(check(drain, "institutional:identity-keyring")).toMatchObject({
      ok: true,
      warning: true,
    });
    expect(await okOf(env, "institutional:jwt-algorithm")).toBe(false);
  });

  test("checks real keyring admission, readiness and handoff without disclosing inputs", async () => {
    const base = without(
      goodEnv(),
      "STEWARD_IDENTITY_JWT_ALG",
      "STEWARD_IDENTITY_JWT_KID",
      "STEWARD_IDENTITY_JWT_PRIVATE_KEY",
    );
    const generate = () => generateKeyPairSync("rsa", { modulusLength: 2048 });
    const first = generate();
    const second = generate();
    const now = Date.now();
    const iso = (offset: number) => new Date(now + offset).toISOString();
    const publishedAt = iso(-2 * 86400000);
    const active = {
      kid: "first",
      alg: "RS256",
      state: "active",
      publishedAt,
      privateKey: first.privateKey.export({ format: "jwk" }),
    };
    const next = {
      kid: "second",
      alg: "RS256",
      state: "next",
      publishedAt: iso(0),
      privateKey: second.privateKey.export({ format: "jwk" }),
    };
    const scheduled = { ...next, activateNotBefore: iso(86400000) };
    const handoff = { ...next, state: "active", publishedAt, activateNotBefore: iso(-1000) };
    const retiring = {
      kid: "sensitive-kid",
      alg: "RS256",
      state: "retiring",
      publishedAt,
      supersededAt: iso(-1000),
      retireNotBefore: iso(-1000 + 87300000),
      publicJwk: first.publicKey.export({ format: "jwk" }),
    };
    const name = "institutional:identity-keyring";
    async function inspect(ring: unknown, extra: Record<string, string> = {}) {
      const result = await run({
        ...base,
        STEWARD_IDENTITY_JWT_KEYRING: JSON.stringify(ring),
        ...extra,
      });
      expect(JSON.stringify(result)).not.toContain(String(active.privateKey.d));
      expect(JSON.stringify(result)).not.toContain("sensitive-kid");
      return check(result, name);
    }
    expect((await inspect([active])).ok).toBe(true);
    expect(await inspect([active, next])).toMatchObject({ ok: true, warning: true });
    expect(await inspect([active, scheduled])).toMatchObject({ ok: true, warning: true });
    expect(
      (await inspect([active, { ...scheduled, publishedAt, activateNotBefore: iso(-1000) }])).ok,
    ).toBe(true);
    expect((await inspect([handoff, retiring])).ok).toBe(true);
    expect((await inspect([handoff, { ...retiring, supersededAt: iso(-1001) }])).detail).toContain(
      "predecessor",
    );
    expect(
      (await inspect([handoff, { ...retiring, retireNotBefore: iso(-1001 + 87300000) }])).detail,
    ).toContain("Retirement too early");
    for (const ring of [
      [],
      {},
      [next],
      [active, handoff],
      [{ ...active, publishedAt: iso(0) }],
      [active, { ...next, publishedAt: undefined }],
      [active, { ...scheduled, activateNotBefore: iso(60000) }],
      [{ ...active, privateKey: "sensitive-kid" }],
      [{ ...active, unknown: true }],
      [handoff, { ...retiring, publicJwk: active.privateKey }],
    ])
      expect((await inspect(ring)).ok).toBe(false);
    for (const key of ["ALG", "KID", "PRIVATE_KEY", "PREVIOUS_PUBLIC_KEYS"]) {
      expect(
        (await inspect([active], { [`STEWARD_IDENTITY_JWT_${key}`]: "sensitive-kid" })).ok,
      ).toBe(false);
    }
    expect((await inspect([active], { STEWARD_IDENTITY_JWT_GATE_TTL: "299s" })).ok).toBe(false);
    expect((await inspect([active], { STEWARD_IDENTITY_JWT_GATE_TTL: "300s" })).ok).toBe(true);
    expect((await inspect([active], { STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL: "10m" })).ok).toBe(false);
    expect((await inspect([active], { STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL: "15m" })).ok).toBe(true);
    expect((await inspect([active], { STEWARD_IDENTITY_JWT_MAX_TOKEN_TTL: "invalid" })).ok).toBe(
      false,
    );
    const ec = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const ecNext = { ...next, alg: "ES256", privateKey: ec.privateKey.export({ format: "jwk" }) };
    expect((await inspect([active, ecNext])).detail).toContain("RS256 pin");
    const third = {
      ...scheduled,
      kid: "third",
      privateKey: generate().privateKey.export({ format: "jwk" }),
    };
    expect((await inspect([active, scheduled, third])).ok).toBe(false);
    const ringEnv = { ...base, STEWARD_IDENTITY_JWT_KEYRING: JSON.stringify([active, next]) };
    expect((await run(ringEnv)).ok).toBe(true);
    expect((await run({ ...ringEnv, STEWARD_INSTITUTIONAL_JWT_ALG: "HS256" })).ok).toBe(false);
    const malformed = await run({ ...base, STEWARD_IDENTITY_JWT_KEYRING: "{sensitive-kid" });
    expect(malformed.ok).toBe(false);
    expect(JSON.stringify(malformed)).not.toContain("sensitive-kid");
  });

  test("requires an exact https issuer and a single explicit audience", async () => {
    expect(
      await okOf(without(goodEnv(), "STEWARD_IDENTITY_JWT_ISSUER"), "institutional:jwt-issuer"),
    ).toBe(false);
    expect(
      await okOf(
        { ...goodEnv(), STEWARD_IDENTITY_JWT_ISSUER: "http://steward.institution.test" },
        "institutional:jwt-issuer",
      ),
    ).toBe(false);
    for (const audience of ["", "*", "a,b"]) {
      expect(
        await okOf(
          { ...goodEnv(), STEWARD_IDENTITY_JWT_AUDIENCE: audience },
          "institutional:jwt-audience",
        ),
      ).toBe(false);
    }
  });

  test("multi-replica deployments require Redis and forbid single-instance acks", async () => {
    const name = "institutional:distributed-rate-limit";
    expect(await okOf(without(goodEnv(), "REDIS_URL"), name)).toBe(false);
    expect(
      await okOf(
        { ...goodEnv(), STEWARD_ACKNOWLEDGE_SINGLE_INSTANCE_GLOBAL_RATE_LIMIT: "true" },
        name,
      ),
    ).toBe(false);
    expect(await okOf({ ...goodEnv(), REDIS_URL: "redis://redis:6379" }, name)).toBe(false);
    expect(
      await okOf(
        { ...goodEnv(), REDIS_URL: "redis://redis:6379", STEWARD_ALLOW_INSECURE_REDIS: "true" },
        name,
      ),
    ).toBe(true);
  });

  test("an undeclared replica count fails and is treated as multi-replica", async () => {
    const env = without(goodEnv(), "STEWARD_REPLICA_COUNT", "REDIS_URL");
    env.STEWARD_ACKNOWLEDGE_SINGLE_INSTANCE_GLOBAL_RATE_LIMIT = "true";
    const result = await run(env);
    expect(check(result, "institutional:replica-count").ok).toBe(false);
    expect(check(result, "institutional:distributed-rate-limit").ok).toBe(false);
  });

  test("single replica without Redis requires an explicit acknowledgement", async () => {
    const env = without(goodEnv(), "REDIS_URL");
    env.STEWARD_REPLICA_COUNT = "1";
    expect(await okOf(env, "institutional:distributed-rate-limit")).toBe(false);
  });

  test("production needs a shared revocation store even for one acknowledged replica", async () => {
    const name = "institutional:token-revocation-store";
    const single = { ...goodEnv(), STEWARD_REPLICA_COUNT: "1" };
    const acked = without(single, "REDIS_URL");
    acked.STEWARD_ACKNOWLEDGE_SINGLE_INSTANCE_GLOBAL_RATE_LIMIT = "true";
    const result = await run(acked);
    // The acknowledgement still satisfies the rate-limit check, but the API
    // would refuse to boot, so the doctor must fail the deploy.
    expect(check(result, "institutional:distributed-rate-limit").ok).toBe(true);
    const revocation = check(result, name);
    expect(revocation.ok).toBe(false);
    expect(revocation.detail).toContain("covers rate limiting only, not token revocation");
    expect(result.ok).toBe(false);

    expect(await okOf(single, name)).toBe(true);
    expect(await okOf(goodEnv(), name)).toBe(true);
    expect(await okOf(without(goodEnv(), "REDIS_URL"), name)).toBe(false);
    const upstash = {
      ...without(single, "REDIS_URL"),
      REDIS_DRIVER: "upstash",
      KV_REST_API_URL: "https://kv.institution.test",
    };
    expect(await okOf(upstash, name)).toBe(false);
    expect(await okOf({ ...upstash, KV_REST_API_TOKEN: "token" }, name)).toBe(true);
    // REDIS_DRIVER=upstash ignores REDIS_URL, as the API does.
    expect(await okOf({ ...single, REDIS_DRIVER: "upstash" }, name)).toBe(false);
  });

  test("local development and test postures do not require Redis for revocation", async () => {
    const name = "institutional:token-revocation-store";
    for (const NODE_ENV of ["development", "test"]) {
      const env = { ...without(goodEnv(), "REDIS_URL"), NODE_ENV };
      expect(await okOf(env, name)).toBe(true);
      expect(await okOf({ ...env, STEWARD_RUNTIME: "workers" }, name)).toBe(false);
    }
  });

  test("the revocation posture matches the rule the API boots with", async () => {
    // A dynamic non-literal specifier keeps tsc's rootDir on packages/cli while
    // bun loads the real @stwd/auth rule for the comparison.
    const authRevocation = "../../../auth/src/revocation";
    const { revocationRequiresRedis } = (await import(authRevocation)) as {
      revocationRequiresRedis: () => boolean;
    };
    const keys = ["NODE_ENV", "STEWARD_RUNTIME", "STEWARD_EMBEDDED", "STEWARD_DB_MODE"] as const;
    const values: Record<(typeof keys)[number], (string | undefined)[]> = {
      NODE_ENV: [undefined, "", "production", "staging", "development", "test", "Production"],
      STEWARD_RUNTIME: [undefined, "workers", "node"],
      STEWARD_EMBEDDED: [undefined, "true", "1"],
      STEWARD_DB_MODE: [undefined, "pglite", "postgres"],
    };
    let postures: Record<string, string | undefined>[] = [{}];
    for (const key of keys) {
      postures = postures.flatMap((posture) =>
        values[key].map((value) => ({ ...posture, [key]: value })),
      );
    }
    const saved = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
    let requiring = 0;
    try {
      for (const posture of postures) {
        for (const key of keys) {
          if (posture[key] === undefined) delete process.env[key];
          else process.env[key] = posture[key];
        }
        const expected = revocationRequiresRedis();
        if (expected) requiring += 1;
        expect({ posture, requires: revocationRequiresRedisFor(posture) }).toEqual({
          posture,
          requires: expected,
        });
      }
    } finally {
      for (const key of keys) {
        if (saved[key] === undefined) delete process.env[key];
        else process.env[key] = saved[key];
      }
    }
    // Both outcomes are exercised, so the comparison cannot pass vacuously.
    expect(requiring).toBeGreaterThan(0);
    expect(requiring).toBeLessThan(postures.length);
  });

  test("accepts a keyring-only audit HMAC config and isolates every audit key", async () => {
    const k2 = strongSecret();
    const ringOnly = {
      ...without(goodEnv(), "STEWARD_AUDIT_HMAC_KEY"),
      STEWARD_AUDIT_HMAC_KEYS: JSON.stringify([{ kid: "k2", key: k2, state: "active" }]),
      STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
    };
    const result = await run(ringOnly);
    expect(check(result, "audit:hmac-keyring").ok).toBe(true);
    expect(result.checks.some((c) => c.name === "env:STEWARD_AUDIT_HMAC_KEY")).toBe(false);
    expect(check(result, "institutional:audit-hmac-distinct").ok).toBe(true);
    expect(JSON.stringify(result).includes(k2)).toBe(false);
    // The active keyring key reused as another root fails isolation.
    expect(
      await okOf({ ...ringOnly, STEWARD_JWT_SECRET: k2 }, "institutional:audit-hmac-distinct"),
    ).toBe(false);
    expect(
      await okOf({ ...ringOnly, STEWARD_MASTER_PASSWORD: k2 }, "institutional:master-key-distinct"),
    ).toBe(false);
    expect(await okOf(without(goodEnv(), "STEWARD_AUDIT_HMAC_KEY"), "audit:hmac-keyring")).toBe(
      false,
    );
  });

  test("audit key isolation compares effective key bytes, not only configured strings", async () => {
    // Synthetic material generated per run: never printed, never a real secret.
    const secret = `s${randomBytes(24).toString("base64url")}`;
    const asHex = Buffer.from(secret, "utf8").toString("hex");
    const long = `l${randomBytes(60).toString("base64url")}`;
    const longHash = createHash("sha256").update(long, "utf8").digest("hex");
    const hexEntry = randomBytes(32).toString("hex");
    const base = goodEnv();
    const verifyOnly = (key: string) => ({
      STEWARD_AUDIT_HMAC_KEYS: JSON.stringify([
        { kid: "k2", key: strongSecret(), state: "active" },
        { kid: "k3", key, state: "verify" },
      ]),
      STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
    });
    const failing: [string, Record<string, string>][] = [
      // A hex audit key decoding to the JWT secret's UTF-8 bytes.
      [
        "institutional:audit-hmac-distinct",
        { ...base, STEWARD_AUDIT_HMAC_KEY: asHex, STEWARD_JWT_SECRET: secret },
      ],
      // A verify-only keyring key equal to the master password's bytes.
      [
        "institutional:master-key-distinct",
        { ...base, ...verifyOnly(asHex), STEWARD_MASTER_PASSWORD: secret },
      ],
      // HMAC-block equivalents.
      [
        "institutional:audit-hmac-distinct",
        { ...base, STEWARD_AUDIT_HMAC_KEY: `${asHex}00`, STEWARD_JWT_SECRET: secret },
      ],
      [
        "institutional:audit-hmac-distinct",
        { ...base, STEWARD_AUDIT_HMAC_KEY: longHash, STEWARD_JWT_SECRET: long },
      ],
      // An execution-auth `keyId:secret` entry.
      [
        "institutional:audit-hmac-distinct",
        { ...base, STEWARD_AUDIT_HMAC_KEY: asHex, STEWARD_EXECUTION_AUTH_SECRET: `v1:${secret}` },
      ],
      // The vault trims the master password before scrypt.
      [
        "institutional:master-key-distinct",
        { ...base, STEWARD_AUDIT_HMAC_KEY: asHex, STEWARD_MASTER_PASSWORD: ` ${secret} ` },
      ],
      // A hex audit key literally equal to an execution-auth entry's secret string.
      [
        "institutional:audit-hmac-distinct",
        {
          ...base,
          STEWARD_AUDIT_HMAC_KEY: hexEntry,
          STEWARD_EXECUTION_AUTH_SECRET: `v1:${hexEntry},v0:${strongSecret()}`,
        },
      ],
    ];
    for (const [name, env] of failing) {
      const result = await run(env);
      expect({ name, ok: check(result, name).ok }).toEqual({ name, ok: false });
      const serialized = JSON.stringify(result);
      for (const v of [secret, asHex, long, hexEntry]) expect(serialized.includes(v)).toBe(false);
    }
    expect(
      await okOf(
        { ...base, STEWARD_AUDIT_HMAC_KEY: asHex, STEWARD_JWT_SECRET: `${secret}x` },
        "institutional:audit-hmac-distinct",
      ),
    ).toBe(true);
    // The CLI rule matches the SOC2 rule built on the real validator.
    const soc2Module = "../../../../scripts/lib/audit-hmac-soc2";
    const { checkAuditHmacKeyring } = (await import(soc2Module)) as {
      checkAuditHmacKeyring: (env: Record<string, string | undefined>) => { id: string };
    };
    // Plus the SOC2-only deprecated JWT fallback (institutional requires the canonical secret).
    const fallback = {
      ...without(base, "STEWARD_JWT_SECRET"),
      STEWARD_AUDIT_HMAC_KEY: asHex,
      STEWARD_SESSION_SECRET: secret,
    };
    let reused = 0;
    for (const env of [...failing.map(([, e]) => e), fallback, base]) {
      const isolation: Record<string, string | undefined> = { ...env, NODE_ENV: "development" };
      const cli = auditKeyReused(
        isolation,
        otherSecretForms(isolation, ["jwt", "master", "execution"]),
      );
      if (cli) reused += 1;
      expect(cli).toBe(checkAuditHmacKeyring(isolation).id === "audit_hmac_key_isolation");
    }
    expect(reused).toBe(failing.length + 1);
  });

  test("the CLI audit keyring rules match the API's keyring validation", async () => {
    // A dynamic non-literal specifier keeps tsc's rootDir on packages/cli while
    // bun loads the real @stwd/db validator for the comparison.
    const keyringModule = "../../../db/src/audit-hmac-keyring";
    const { parseAuditHmacKeyring } = (await import(keyringModule)) as {
      parseAuditHmacKeyring: (env: Record<string, string | undefined>) => unknown;
    };
    const dev = "dev-audit-hmac-key-do-not-use-in-production-aaaaaaaaaaaaaaaaaaaaaaaa";
    const a = "4f".repeat(32);
    const b = "5e".repeat(32);
    const long = "5a".repeat(80);
    const longHash = createHash("sha256").update(Buffer.from(long, "hex")).digest("hex");
    const ring = (...e: [string, string, string][]) =>
      JSON.stringify(e.map(([kid, key, state]) => ({ kid, key, state })));
    const cases: Record<string, string | undefined>[] = [
      {},
      { STEWARD_AUDIT_HMAC_KEY: a },
      { STEWARD_AUDIT_HMAC_KEY: "short" },
      { STEWARD_AUDIT_HMAC_KEY: "" },
      { STEWARD_AUDIT_HMAC_KEYS: "" },
      { STEWARD_AUDIT_HMAC_KEY: a, STEWARD_AUDIT_HMAC_ACTIVE_KID: "" },
      { STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2" },
      { STEWARD_AUDIT_HMAC_KEY: a, STEWARD_AUDIT_HMAC_ACTIVE_KID: "legacy" },
      { STEWARD_AUDIT_HMAC_KEYS: ring(["k2", b, "active"]), STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2" },
      { STEWARD_AUDIT_HMAC_KEYS: ring(["k2", b, "active"]) },
      { STEWARD_AUDIT_HMAC_KEYS: ring(["k2", b, "active"]), STEWARD_AUDIT_HMAC_ACTIVE_KID: "k9" },
      { STEWARD_AUDIT_HMAC_KEYS: ring(["k2", b, "verify"]), STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2" },
      {
        STEWARD_AUDIT_HMAC_KEY: a,
        STEWARD_AUDIT_HMAC_KEYS: ring(["k2", b, "verify"]),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "legacy",
      },
      {
        STEWARD_AUDIT_HMAC_KEY: a,
        STEWARD_AUDIT_HMAC_KEYS: ring(["k2", b, "active"]),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "legacy",
      },
      {
        STEWARD_AUDIT_HMAC_KEY: a,
        STEWARD_AUDIT_HMAC_KEYS: ring(["legacy", b, "active"]),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "legacy",
      },
      {
        STEWARD_AUDIT_HMAC_KEYS: ring(["k2", b, "active"], ["k2", a, "verify"]),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
      },
      {
        STEWARD_AUDIT_HMAC_KEY: a,
        STEWARD_AUDIT_HMAC_KEYS: ring(["k2", `${a}00`, "active"]),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
      },
      {
        STEWARD_AUDIT_HMAC_KEY: long,
        STEWARD_AUDIT_HMAC_KEYS: ring(["k2", longHash, "active"]),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
      },
      { STEWARD_AUDIT_HMAC_KEYS: "[not json", STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2" },
      {
        STEWARD_AUDIT_HMAC_KEYS: ring(["bad kid", b, "active"]),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "bad kid",
      },
      { STEWARD_AUDIT_HMAC_KEY: dev },
      { STEWARD_AUDIT_HMAC_KEY: Buffer.from(dev).toString("hex") },
      {
        STEWARD_AUDIT_HMAC_KEY: a,
        STEWARD_AUDIT_HMAC_KEYS: ring(["k2", dev, "active"]),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
      },
    ];
    let accepted = 0;
    for (const NODE_ENV of ["production", "development", undefined]) {
      for (const c of cases) {
        const env = { ...c, NODE_ENV };
        let expected = true;
        try {
          // The doctor never relies on the development fallback.
          parseAuditHmacKeyring({ ...env, STEWARD_ALLOW_DEV_SECRETS: undefined });
        } catch {
          expected = false;
        }
        if (expected) accepted += 1;
        expect({ env, ok: validateAuditHmacEnv(env).ok }).toEqual({ env, ok: expected });
      }
    }
    expect(accepted).toBeGreaterThan(0);
    expect(accepted).toBeLessThan(cases.length * 3);
  });

  test("requires explicit https RPC URLs and flags public shared RPCs", async () => {
    expect(await okOf(without(goodEnv(), "RPC_URL"), "institutional:explicit-rpc")).toBe(false);
    expect(
      await okOf(
        { ...goodEnv(), STEWARD_EVM_RPC_URL_1: "http://eth.rpc.institution.test" },
        "institutional:explicit-rpc",
      ),
    ).toBe(false);
    expect(
      await okOf({ ...goodEnv(), SIWE_RPC_1: "not-a-url" }, "institutional:explicit-rpc"),
    ).toBe(false);

    const publicRpc = await run({ ...goodEnv(), RPC_URL: "https://mainnet.base.org" });
    const warn = check(publicRpc, "institutional:private-rpc");
    expect(warn.ok).toBe(true);
    expect(warn.warning).toBe(true);
    const strictPublic = await run({
      ...goodEnv(),
      RPC_URL: "https://mainnet.base.org",
      STEWARD_INSTITUTIONAL_REJECT_PUBLIC_RPC: "true",
    });
    expect(check(strictPublic, "institutional:private-rpc").ok).toBe(false);
    expect(strictPublic.ok).toBe(false);
  });

  function runCli(envPath: string) {
    return spawnSync(
      process.execPath,
      ["packages/cli/src/index.ts", "doctor", "--institutional", "--json", "--env", envPath],
      {
        cwd: resolve(import.meta.dir, "../../../.."),
        env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "" },
        encoding: "utf8",
        timeout: 10_000,
      },
    );
  }

  test("the real CLI exits nonzero for --institutional --json on an empty env", () => {
    const result = runCli("/dev/null");
    expect(result.status).toBe(1);
    const parsed = JSON.parse(result.stdout) as { ok: boolean; checks: { name: string }[] };
    expect(parsed.ok).toBe(false);
    expect(parsed.checks.some((entry) => entry.name === "institutional:node-env")).toBe(true);
    expect(parsed.checks.some((entry) => entry.name.startsWith("api:"))).toBe(false);
  });

  test("the real CLI exits zero for a hardened env file", () => {
    const dir = mkdtempSync(join(tmpdir(), "steward-doctor-inst-cli-"));
    try {
      const result = runCli(writeEnv(dir, goodEnv()));
      expect(result.status).toBe(0);
      expect((JSON.parse(result.stdout) as { ok: boolean }).ok).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
