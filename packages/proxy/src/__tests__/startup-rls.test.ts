import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { redactedThrownDiagnostics } from "@stwd/shared";
import { assertProxyRlsReady, migrationConfigFailureCode } from "../startup-rls";

describe("proxy RLS startup gate", () => {
  const db = { execute: async () => [] };

  const pg = {
    DATABASE_URL: "postgresql://proxy.invalid/db",
    STEWARD_APP_DATABASE_ROLE: "steward_app",
    STEWARD_BOOTSTRAP_DATABASE_ROLE: "steward_bootstrap_owner",
    STEWARD_MIGRATION_DATABASE_ROLE: "steward_migrator",
    STEWARD_PLATFORM_DATABASE_ROLE: "steward_platform",
  };

  test("enforces every environment except explicit development and test", async () => {
    for (const NODE_ENV of ["development", "test", undefined, "", "staging", "production"]) {
      const env = { ...pg, NODE_ENV };
      let checked = false;
      await assertProxyRlsReady(db, env, async () => {
        checked = true;
      });
      const enforced = NODE_ENV !== "development" && NODE_ENV !== "test";
      expect(checked).toBe(enforced);
      if (enforced) {
        await expect(
          assertProxyRlsReady(db, { ...env, STEWARD_DB_MODE: "pglite" }, async () => {}),
        ).rejects.toThrow("RLS_READINESS_PGLITE_WITHOUT_OVERRIDE");
      }
    }
  });

  test("passes steward-owned mode and rejects invalid modes", async () => {
    await assertProxyRlsReady(
      db,
      {
        ...pg,
        STEWARD_MIGRATION_READINESS_MODE: " steward-owned ",
        STEWARD_CORE_REPAIR_EXPECTED_SCHEMA: "public",
      },
      async (_, options) => {
        expect(options.migrationReadinessMode).toBe("steward-owned");
      },
    );
    for (const NODE_ENV of ["development", "test", "production"]) {
      await expect(
        assertProxyRlsReady(db, { ...pg, NODE_ENV, STEWARD_MIGRATION_READINESS_MODE: "unknown" }),
      ).rejects.toThrow("RLS_READINESS_MIGRATION_CONFIG_MODE_INVALID");
    }
  });

  test("names the rejected migration setting with a fixed allowlisted code", async () => {
    const cases = [
      [{ NODE_ENV: "production", SKIP_MIGRATIONS: "1" }, "MODE_REQUIRED"],
      [{ STEWARD_MIGRATION_READINESS_MODE: "secret-mode-value" }, "MODE_INVALID"],
      [
        {
          STEWARD_MIGRATION_READINESS_MODE: "steward-owned",
          STEWARD_CORE_REPAIR_EXPECTED_SCHEMA: "secret_schema",
        },
        "SCHEMA_REQUIRED",
      ],
    ] as const;
    for (const [env, suffix] of cases) {
      const code = `RLS_READINESS_MIGRATION_CONFIG_${suffix}`;
      const error = await assertProxyRlsReady(db, { ...pg, ...env }, async () => {}).then(
        () => null,
        (thrown: unknown) => thrown,
      );
      expect(redactedThrownDiagnostics(error)).toEqual({ errorClass: "Error", errorCode: code });
      expect((error as Error).message).toBe(code);
      expect((error as Error).message).not.toContain("secret");
    }
    // Anything the resolver throws untyped stays the generic fixed code.
    expect(migrationConfigFailureCode(new Error("private value"))).toBe(
      "RLS_READINESS_MIGRATION_CONFIG_INVALID",
    );
    expect(migrationConfigFailureCode({ reason: "mode_invalid" })).toBe(
      "RLS_READINESS_MIGRATION_CONFIG_INVALID",
    );
  });

  test("times out a pending catalog check and refuses invalid budgets", async () => {
    await expect(
      assertProxyRlsReady(
        db,
        { ...pg, STEWARD_STARTUP_RLS_TIMEOUT_MS: "10" },
        () => new Promise<never>(() => {}),
      ),
    ).rejects.toThrow("RLS_READINESS_TIMEOUT");
    await expect(
      assertProxyRlsReady(db, { ...pg, STEWARD_STARTUP_PHASE_TIMEOUT_MS: "0" }),
    ).rejects.toThrow("RLS_READINESS_TIMEOUT_INVALID");
  });

  test("fails closed without role expectations", async () => {
    await expect(
      assertProxyRlsReady(db, { NODE_ENV: "production", DATABASE_URL: pg.DATABASE_URL }),
    ).rejects.toThrow("RLS_READINESS_ROLES_REQUIRED");
  });

  test("checks the exact app and platform roles before serving", async () => {
    let options: unknown;
    await assertProxyRlsReady(
      db,
      {
        ...pg,
        NODE_ENV: "production",
      },
      async (_database, received) => {
        options = received;
      },
    );
    expect(options).toEqual({
      migrationReadinessMode: "drizzle",
      expectedRole: "steward_app",
      expectedPlatformRole: "steward_platform",
      expectedBootstrapRole: "steward_bootstrap_owner",
      expectedMigrationRole: "steward_migrator",
    });
  });

  test("does not require PostgreSQL readiness in test/development", async () => {
    await expect(assertProxyRlsReady(db, { NODE_ENV: "test" })).resolves.toBeUndefined();
  });

  test("loads the application only after the production readiness gate", () => {
    const source = readFileSync(new URL("../index.ts", import.meta.url), "utf8");
    const readiness = source.indexOf("await assertProxyRlsReady(getDb())");
    const appImport = source.indexOf('await import("./app")');
    expect(readiness).toBeGreaterThan(-1);
    expect(appImport).toBeGreaterThan(readiness);
    expect(source).not.toContain('import app from "./app"');
  });
});
