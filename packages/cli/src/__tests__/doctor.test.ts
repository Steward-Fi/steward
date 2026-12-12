import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { ApiError, type StewardApiClient } from "../api";
import { publicOriginChecks, runDoctor } from "../doctor";
import { describeSecret } from "../format";
import { INSTITUTIONAL_ENV_KEYS } from "../institutional";

// runDoctor deliberately lets the real process env override the .env file
// ({ ...parseEnv(envPath), ...process.env }). These tests assert on exact
// file-driven values ("missing", "present (64 bytes)"), so any ambient
// secret var — e.g. CI's STEWARD_MASTER_PASSWORD / STEWARD_AUDIT_HMAC_KEY
// step env — would override the fixture and break them. Scrub the
// doctor-read vars for the duration of this file and restore them after so
// sibling files in the same process see the original env.
const DOCTOR_ENV_KEYS = [
  "DATABASE_URL",
  "STEWARD_MASTER_PASSWORD",
  "STEWARD_JWT_SECRET",
  "STEWARD_EMAIL_CODE_SECRET",
  "STEWARD_EXECUTION_AUTH_SECRET",
  "STEWARD_KDF_SALT",
  "STEWARD_AUDIT_HMAC_KEY",
  "STEWARD_AUDIT_SIGNING_KEY",
  "STEWARD_PLATFORM_KEY_SCOPES",
  "STEWARD_PROXY_REQUEST_SIGNING_SECRETS",
  "NODE_ENV",
  "APP_URL",
  "PASSKEY_ORIGIN",
  "PASSKEY_RP_ID",
  "EMAIL_FROM",
  "RESEND_API_KEY",
  "EMAIL_AUTH_REDIRECT_BASE_URL",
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

describe("operator-integrity diagnostics", () => {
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

  function goodEnv(): Record<string, string> {
    return {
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
      PASSKEY_RP_ID: "institution.test",
      STEWARD_INSTITUTIONAL_JWT_ALG: "RS256",
      STEWARD_IDENTITY_JWT_ALG: "RS256",
      STEWARD_IDENTITY_JWT_PRIVATE_KEY: "-----BEGIN PRIVATE KEY-----fake-----END PRIVATE KEY-----",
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
    const env = without(
      goodEnv(),
      "STEWARD_IDENTITY_JWT_ALG",
      "STEWARD_IDENTITY_JWT_PRIVATE_KEY",
      "REDIS_URL",
    );
    env.STEWARD_INSTITUTIONAL_JWT_ALG = "HS256";
    env.STEWARD_REPLICA_COUNT = "1";
    env.STEWARD_ACKNOWLEDGE_SINGLE_INSTANCE_GLOBAL_RATE_LIMIT = "true";
    const result = await run(env);
    expect(result.checks.filter((entry) => !entry.ok).map((entry) => entry.name)).toEqual([]);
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

describe("doctor public origin config (no hosted-domain fallback)", () => {
  const good = {
    APP_URL: "https://wallet.example.com",
    PASSKEY_ORIGIN: "https://wallet.example.com",
    PASSKEY_RP_ID: "example.com",
    EMAIL_FROM: "login@example.com",
    RESEND_API_KEY: "re_test",
  };

  test("production-like config fails on every unset public origin value", () => {
    const [check] = publicOriginChecks({ RESEND_API_KEY: "re_test" }, true);
    expect(check?.name).toBe("config:public-origin");
    expect(check?.ok).toBe(false);
    for (const key of ["APP_URL", "PASSKEY_ORIGIN", "PASSKEY_RP_ID", "EMAIL_FROM"]) {
      expect(check?.detail).toContain(`${key} is not set`);
    }
    expect(check?.detail).toContain("no hosted-domain fallback");
  });

  test("production-like config rejects http and a mismatched RP ID", () => {
    const [http] = publicOriginChecks({ ...good, APP_URL: "http://wallet.example.com" }, true);
    expect(http?.ok).toBe(false);
    expect(http?.detail).toContain("APP_URL must be https");
    const [rp] = publicOriginChecks({ ...good, PASSKEY_RP_ID: "other.example" }, true);
    expect(rp?.ok).toBe(false);
    expect(rp?.detail).toContain("PASSKEY_RP_ID must equal the PASSKEY_ORIGIN host");
  });

  test("a complete production config passes without a warning", () => {
    const [check] = publicOriginChecks(good, true);
    expect(check?.ok).toBe(true);
    expect(check?.warning).toBeUndefined();
  });

  test("an external email-auth redirect base is flagged as a warning", () => {
    const [check] = publicOriginChecks(
      { ...good, EMAIL_AUTH_REDIRECT_BASE_URL: "https://other.example" },
      true,
    );
    expect(check?.ok).toBe(true);
    expect(check?.warning).toBe(true);
    expect(check?.detail).toContain("https://other.example");
  });

  test("development config warns about loopback defaults instead of failing", () => {
    const [check] = publicOriginChecks({}, false);
    expect(check?.ok).toBe(true);
    expect(check?.warning).toBe(true);
    expect(check?.detail).toContain("loopback development defaults");
  });

  test("runDoctor reports the check and fails it for NODE_ENV=production", async () => {
    const dir = mkdtempSync(join(tmpdir(), "steward-doctor-origin-"));
    try {
      const envPath = join(dir, ".env");
      writeFileSync(envPath, "NODE_ENV=production\n");
      const api = {
        baseUrl: "http://stub.local",
        request: async () => {
          throw new Error("offline");
        },
      } as unknown as StewardApiClient;
      const result = await runDoctor({ envPath, api });
      const check = result.checks.find((entry) => entry.name === "config:public-origin");
      expect(check?.ok).toBe(false);
      expect(result.ok).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
