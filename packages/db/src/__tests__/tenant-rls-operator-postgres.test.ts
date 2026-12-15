import { afterAll, beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import { createHash, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import postgres from "postgres";
import { createDb } from "../client";
import { assertRlsDeploymentSafety } from "../rls-deployment-safety";

const describeWithPostgres = process.env.DATABASE_URL ? describe : describe.skip;
setDefaultTimeout(360_000);

const suffix = randomUUID().replaceAll("-", "").slice(0, 16);
const databaseName = `steward_rls_${suffix}`;
const appRole = `steward_app_${suffix}`;
const migrationRole = `steward_migrator_${suffix}`;
const definerRole = `steward_definer_${suffix}`;
const platformRole = `steward_platform_${suffix}`;
const appRolePassword = randomUUID().replaceAll("-", "");
const migrationRolePassword = randomUUID().replaceAll("-", "");
const platformRolePassword = randomUUID().replaceAll("-", "");
const defaultTenantKey = `rls-startup-default-${suffix}`;

function databaseUrl(database: string): string {
  const url = new URL(process.env.DATABASE_URL as string);
  url.pathname = `/${database}`;
  return url.toString();
}

function appDatabaseUrl(): string {
  const url = new URL(databaseUrl(databaseName));
  url.username = appRole;
  url.password = appRolePassword;
  return url.toString();
}

function platformDatabaseUrl(): string {
  const url = new URL(databaseUrl(databaseName));
  url.username = platformRole;
  url.password = platformRolePassword;
  return url.toString();
}

function migrationDatabaseUrl(database = databaseName): string {
  const url = new URL(databaseUrl(database));
  url.username = migrationRole;
  url.password = migrationRolePassword;
  return url.toString();
}

async function runCommand(command: string[], env: Record<string, string | undefined> = {}) {
  const child = Bun.spawn(command, {
    cwd: new URL("../../../../", import.meta.url).pathname,
    env: { ...process.env, ...env },
    stdout: "pipe",
    stderr: "pipe",
  });
  const [exitCode, stdout, stderr] = await Promise.all([
    child.exited,
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
  ]);
  if (exitCode !== 0) {
    throw new Error(`operator command failed (${exitCode}): ${stderr || stdout}`);
  }
  return stdout;
}

async function runOperatorScript(name: string) {
  const asMigrator = name === "rls-activate.sql" || name === "rls-rollback.sql";
  return runCommand([
    "psql",
    "--no-psqlrc",
    "--dbname",
    asMigrator ? migrationDatabaseUrl() : databaseUrl(databaseName),
    "-v",
    `steward_app_role=${appRole}`,
    "-v",
    `steward_migration_role=${migrationRole}`,
    "-v",
    `steward_bootstrap_role=${definerRole}`,
    "-v",
    `steward_platform_role=${platformRole}`,
    "-f",
    `scripts/postgres/${name}`,
  ]);
}

async function reserveLoopbackPort(): Promise<number> {
  const listener = Bun.listen({
    hostname: "127.0.0.1",
    port: 0,
    socket: { data() {} },
  });
  const port = listener.port;
  await listener.stop(true);
  return port;
}

async function proveRestrictedApiStartupReadiness(platformKey: string, expectedStatus = 200) {
  const port = await reserveLoopbackPort();
  const probeToken = `rls-ready-${suffix}`;
  const child = Bun.spawn(["bun", "run", "packages/api/src/index.ts"], {
    cwd: new URL("../../../../", import.meta.url).pathname,
    env: {
      ...process.env,
      PORT: String(port),
      STEWARD_BIND_HOST: "127.0.0.1",
      NODE_ENV: "production",
      SKIP_MIGRATIONS: "true",
      STEWARD_MIGRATION_READINESS_MODE: "drizzle",
      DATABASE_DRIVER: "postgres-js",
      DATABASE_URL: appDatabaseUrl(),
      STEWARD_APP_DATABASE_ROLE: appRole,
      STEWARD_BOOTSTRAP_DATABASE_ROLE: definerRole,
      STEWARD_MIGRATION_DATABASE_ROLE: migrationRole,
      STEWARD_PLATFORM_DATABASE_URL: platformDatabaseUrl(),
      STEWARD_PLATFORM_DATABASE_ROLE: platformRole,
      STEWARD_PLUGINS: "capabilities",
      STEWARD_ENABLE_TRADING: "false",
      // Production money-path limits require the integration job's Redis service.
      STEWARD_REDIS_REQUIRED: "true",
      STEWARD_REDIS_URL: "",
      KV_REST_API_URL: "",
      KV_REST_API_TOKEN: "",
      UPSTASH_REDIS_REST_URL: "",
      UPSTASH_REDIS_REST_TOKEN: "",
      APP_URL: `http://127.0.0.1:${port}`,
      STEWARD_JWT_SECRET: `rls-startup-jwt-${suffix}-0123456789abcdef`,
      STEWARD_KDF_SALT: "ab".repeat(32),
      STEWARD_AUDIT_HMAC_KEY: "cd".repeat(32),
      STEWARD_DEFAULT_TENANT_KEY: defaultTenantKey,
      STEWARD_MASTER_PASSWORD: `rls-startup-master-${suffix}`,
      STEWARD_PLATFORM_KEYS: platformKey,
      STEWARD_PLATFORM_KEY_SCOPES: JSON.stringify({ [platformKey]: ["platform:*"] }),
      STEWARD_READY_PROBE_TOKEN: probeToken,
      STEWARD_ACK_LOCAL_CUSTODY: "true",
      STEWARD_ALLOW_MEMORY_AUTH_STORES: "false",
      STEWARD_ALLOW_INSECURE_AUTH_STORES: "false",
    },
    stdout: "pipe",
    stderr: "pipe",
  });
  const stdoutPromise = new Response(child.stdout).text();
  const stderrPromise = new Response(child.stderr).text();
  type ReadinessProof = {
    status?: string;
    checks?: Record<string, { ok?: boolean; source?: string }>;
  };
  let proof: ReadinessProof | null = null;

  try {
    const deadline = Date.now() + 30_000;
    while (Date.now() < deadline && child.exitCode === null) {
      try {
        const response = await fetch(`http://127.0.0.1:${port}/ready`, {
          headers: { "x-steward-probe-token": probeToken },
          signal: AbortSignal.timeout(1_000),
        });
        if (response.status === expectedStatus) {
          proof = (await response.json()) as ReadinessProof;
          break;
        }
      } catch {
        // The real entrypoint is still starting. Keep polling within the bound.
      }
      await Bun.sleep(100);
    }
  } finally {
    if (child.exitCode === null) child.kill("SIGTERM");
    await child.exited;
  }

  const [stdout, stderr] = await Promise.all([stdoutPromise, stderrPromise]);
  if (!proof) {
    throw new Error(`restricted API did not become ready:\n${stderr || stdout}`);
  }
  return proof;
}

describeWithPostgres("SEC-169 operator lifecycle on the real Steward schema", () => {
  const admin = postgres(process.env.DATABASE_URL as string, { max: 1 });
  const hostileSchemaDatabase = `steward_foreign_schema_${suffix}`;
  const hostileObjectDatabase = `steward_foreign_object_${suffix}`;

  beforeAll(async () => {
    await admin.unsafe(
      `CREATE ROLE ${migrationRole} LOGIN PASSWORD '${migrationRolePassword}' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION`,
    );
  });

  afterAll(async () => {
    await admin.unsafe(`DROP DATABASE IF EXISTS ${databaseName} WITH (FORCE)`);
    await admin.unsafe(`DROP DATABASE IF EXISTS ${hostileSchemaDatabase} WITH (FORCE)`);
    await admin.unsafe(`DROP DATABASE IF EXISTS ${hostileObjectDatabase} WITH (FORCE)`);
    await admin.unsafe(`DROP ROLE IF EXISTS ${appRole}`);
    await admin.unsafe(`DROP ROLE IF EXISTS ${migrationRole}`);
    await admin.unsafe(`DROP ROLE IF EXISTS ${definerRole}`);
    await admin.unsafe(`DROP ROLE IF EXISTS ${platformRole}`);
    await admin.end();
  });

  async function provisionMigrationTarget(targetDatabase: string) {
    await admin.unsafe(`CREATE DATABASE ${targetDatabase}`);
    const target = postgres(databaseUrl(targetDatabase), { max: 1 });
    try {
      await target.unsafe(`ALTER SCHEMA public OWNER TO ${migrationRole}`);
      await target.unsafe(`CREATE SCHEMA drizzle AUTHORIZATION ${migrationRole}`);
      await target.unsafe(`CREATE SCHEMA steward_rls AUTHORIZATION ${migrationRole}`);
      await target.unsafe(`CREATE SCHEMA steward_bootstrap AUTHORIZATION ${migrationRole}`);
      // Immutable migration 0111 executes CREATE SCHEMA IF NOT EXISTS; PostgreSQL
      // requires database CREATE even when the admin already provisioned those
      // exact schemas. Bound the grant to the release and revoke it below before
      // any runtime role is activated. NOCREATEDB remains unchanged throughout.
      await target.unsafe(
        `GRANT CONNECT, CREATE ON DATABASE ${targetDatabase} TO ${migrationRole}`,
      );
    } finally {
      await target.end();
    }
  }

  test("rejects foreign schemas and non-table public objects before creating a ledger", async () => {
    for (const [targetDatabase, hostileSql] of [
      [hostileSchemaDatabase, "CREATE SCHEMA unrelated"],
      [hostileObjectDatabase, "CREATE VIEW public.unrelated_view AS SELECT 1 AS value"],
    ] as const) {
      await provisionMigrationTarget(targetDatabase);
      const target = postgres(databaseUrl(targetDatabase), { max: 1 });
      try {
        await target.unsafe(hostileSql);
      } finally {
        await target.end();
      }
      let rejected: unknown;
      try {
        await runCommand(["bun", "run", "--cwd", "packages/api", "migrate"], {
          DATABASE_URL: migrationDatabaseUrl(targetDatabase),
          STEWARD_PLUGINS: "capabilities",
          STEWARD_ENABLE_TRADING: "false",
          STEWARD_MASTER_PASSWORD: `restricted-migrator-master-${suffix}`,
        });
      } catch (error) {
        rejected = error;
      }
      expect(rejected).toBeInstanceOf(Error);
      const inspect = postgres(databaseUrl(targetDatabase), { max: 1 });
      try {
        await inspect.unsafe(`REVOKE CREATE ON DATABASE ${targetDatabase} FROM ${migrationRole}`);
        const [ledger] = await inspect<{ ledger: string | null }[]>`
          SELECT to_regclass('drizzle.__drizzle_migrations')::text AS ledger
        `;
        expect(ledger?.ledger).toBeNull();
      } finally {
        await inspect.end();
      }
    }
  });

  test("bootstraps, activates, rolls back, reactivates, and reruns the migrator", async () => {
    const [adminRole] = await admin<{ rolsuper: boolean }[]>`
      SELECT rolsuper FROM pg_roles WHERE rolname = current_user
    `;
    expect(adminRole?.rolsuper).toBe(true);
    await provisionMigrationTarget(databaseName);

    const firstMigration = await runCommand(["bun", "run", "--cwd", "packages/api", "migrate"], {
      DATABASE_URL: migrationDatabaseUrl(),
      STEWARD_PLUGINS: "capabilities",
      STEWARD_ENABLE_TRADING: "false",
      STEWARD_MASTER_PASSWORD: `restricted-migrator-master-${suffix}`,
    });
    expect(firstMigration).toMatch(/\[migrate\] Core migrations applied: [1-9][0-9]*/);
    expect(firstMigration).toContain("Plugin migration ledgers reconciled: 1");

    const db = postgres(databaseUrl(databaseName), { max: 1 });
    try {
      await db.unsafe(`REVOKE CREATE ON DATABASE ${databaseName} FROM ${migrationRole}`);
      const [restrictedRelease] = await db<
        {
          core_rows: number;
          plugin_rows: number;
          migrator_super: boolean;
          migrator_bypassrls: boolean;
          migrator_createrole: boolean;
          migrator_createdb: boolean;
          migrator_database_create: boolean;
          migrator_public_create: boolean;
          migrator_drizzle_create: boolean;
        }[]
      >`
        SELECT
          (SELECT count(*)::int FROM drizzle.__drizzle_migrations) AS core_rows,
          (
            SELECT count(*)::int
            FROM drizzle.__drizzle_migrations_plugin_capabilities
          ) AS plugin_rows,
          role.rolsuper AS migrator_super,
          role.rolbypassrls AS migrator_bypassrls,
          role.rolcreaterole AS migrator_createrole,
          role.rolcreatedb AS migrator_createdb,
          has_database_privilege(${migrationRole}, current_database(), 'CREATE') AS migrator_database_create,
          has_schema_privilege(${migrationRole}, 'public', 'CREATE') AS migrator_public_create,
          has_schema_privilege(${migrationRole}, 'drizzle', 'CREATE') AS migrator_drizzle_create
        FROM pg_roles role
        WHERE role.rolname = ${migrationRole}
      `;
      expect(restrictedRelease?.core_rows).toBeGreaterThan(0);
      expect(restrictedRelease?.plugin_rows).toBeGreaterThan(0);
      expect(restrictedRelease).toMatchObject({
        migrator_super: false,
        migrator_bypassrls: false,
        migrator_createrole: false,
        migrator_createdb: false,
        migrator_database_create: false,
        migrator_public_create: true,
        migrator_drizzle_create: true,
      });

      const collisionSuccessor = "0118_generic_intent_execution_delete_fence";
      const collisionHash = createHash("sha256")
        .update(readFileSync(new URL(`../../drizzle/${collisionSuccessor}.sql`, import.meta.url)))
        .digest("hex");
      await db`DROP TRIGGER agents_active_intent_execution_fence ON public.agents`;
      await db`DROP FUNCTION public.steward_guard_generic_intent_execution_delete()`;
      await db`DROP INDEX public.webhook_deliveries_predecessor_idx`;
      await db`
        ALTER TABLE public.webhook_deliveries
          DROP CONSTRAINT webhook_deliveries_predecessor_fk,
          DROP COLUMN predecessor_delivery_id,
          DROP COLUMN claim_token
      `;
      await db`DELETE FROM drizzle.__drizzle_migrations WHERE hash = ${collisionHash}`;

      const collisionUpgrade = await runCommand(
        ["bun", "run", "--cwd", "packages/api", "migrate"],
        {
          DATABASE_URL: migrationDatabaseUrl(),
          STEWARD_PLUGINS: "capabilities",
          STEWARD_ENABLE_TRADING: "false",
          STEWARD_MASTER_PASSWORD: `restricted-migrator-master-${suffix}`,
        },
      );
      expect(collisionUpgrade).toMatch(/^\[migrate\] Core migrations applied: 1$/m);
      const [collisionRecovered] = await db<
        Array<{
          ledger_rows: number;
          trigger_exists: boolean;
          predecessor_column_exists: boolean;
          claim_column_exists: boolean;
        }>
      >`
        SELECT
          (SELECT count(*)::int FROM drizzle.__drizzle_migrations WHERE hash = ${collisionHash}) AS ledger_rows,
          to_regclass('public.agents') IS NOT NULL AND EXISTS (
            SELECT 1 FROM pg_trigger
            WHERE tgrelid = 'public.agents'::regclass
              AND tgname = 'agents_active_intent_execution_fence'
              AND NOT tgisinternal
          ) AS trigger_exists,
          EXISTS (
            SELECT 1 FROM pg_attribute
            WHERE attrelid = 'public.webhook_deliveries'::regclass
              AND attname = 'predecessor_delivery_id' AND NOT attisdropped
          ) AS predecessor_column_exists,
          EXISTS (
            SELECT 1 FROM pg_attribute
            WHERE attrelid = 'public.webhook_deliveries'::regclass
              AND attname = 'claim_token' AND NOT attisdropped
          ) AS claim_column_exists
      `;
      expect(collisionRecovered).toEqual({
        ledger_rows: 1,
        trigger_exists: true,
        predecessor_column_exists: true,
        claim_column_exists: true,
      });

      const [installed] = await db<{ relations: number; policies: number }[]>`
        SELECT count(DISTINCT c.relname)::int AS relations, count(*)::int AS policies
        FROM pg_policy p
        JOIN pg_class c ON c.oid = p.polrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
      `;
      // Core contributes 80 policy-bearing relations/82 policies; the enabled
      // capabilities plugin adds four relations with one tenant isolation
      // and one role-bound maintenance policy each (migration 0006).
      expect(installed).toEqual({ relations: 84, policies: 90 });

      await runOperatorScript("rls-bootstrap.sql");
      await runOperatorScript("rls-upgrade-personal-lifecycle.sql");
      // Bootstrap grants database CREATE for provisioning. Return to the restricted release role.
      await db.unsafe(`REVOKE CREATE ON DATABASE ${databaseName} FROM ${migrationRole}`);
      await admin.unsafe(`ALTER ROLE ${appRole} PASSWORD '${appRolePassword}'`);
      await admin.unsafe(`ALTER ROLE ${platformRole} PASSWORD '${platformRolePassword}'`);
      const roleRows = await db<
        {
          rolname: string;
          rolcanlogin: boolean;
          rolbypassrls: boolean;
          rolsuper: boolean;
        }[]
      >`
        SELECT rolname, rolcanlogin, rolbypassrls, rolsuper
        FROM pg_roles WHERE rolname IN (${appRole}, ${migrationRole}, ${definerRole}, ${platformRole})
        ORDER BY rolname
      `;
      expect(roleRows).toHaveLength(4);
      expect(roleRows.find((row) => row.rolname === appRole)).toMatchObject({
        rolcanlogin: true,
        rolbypassrls: false,
        rolsuper: false,
      });
      expect(roleRows.find((row) => row.rolname === migrationRole)).toMatchObject({
        rolcanlogin: true,
        rolbypassrls: false,
        rolsuper: false,
      });
      expect(roleRows.find((row) => row.rolname === definerRole)).toMatchObject({
        rolcanlogin: false,
        rolbypassrls: true,
        rolsuper: false,
      });
      expect(roleRows.find((row) => row.rolname === platformRole)).toMatchObject({
        rolcanlogin: true,
        rolbypassrls: false,
        rolsuper: false,
      });
      const [schemaBoundary] = await db<
        {
          app_schema_create: boolean;
          platform_schema_create: boolean;
          public_schema_create: boolean;
          migrator_public_create: boolean;
          migrator_drizzle_create: boolean;
          migrator_rls_create: boolean;
          migrator_bootstrap_create: boolean;
          migrator_other_schema_create: boolean;
          wrong_relation_owner_count: number;
        }[]
      >`
        SELECT
          EXISTS (
            SELECT 1 FROM pg_namespace namespace
            WHERE namespace.nspname IN ('public', 'drizzle', 'steward_rls', 'steward_bootstrap')
              AND has_schema_privilege(${appRole}, namespace.nspname, 'CREATE')
          ) AS app_schema_create,
          EXISTS (
            SELECT 1 FROM pg_namespace namespace
            WHERE namespace.nspname IN ('public', 'drizzle', 'steward_rls', 'steward_bootstrap')
              AND has_schema_privilege(${platformRole}, namespace.nspname, 'CREATE')
          ) AS platform_schema_create,
          EXISTS (
            SELECT 1 FROM pg_namespace namespace
            CROSS JOIN LATERAL aclexplode(COALESCE(namespace.nspacl, '{}'::aclitem[])) privilege
            WHERE namespace.nspname IN ('public', 'drizzle', 'steward_rls', 'steward_bootstrap')
              AND privilege.grantee = 0
              AND privilege.privilege_type = 'CREATE'
          ) AS public_schema_create,
          has_schema_privilege(${migrationRole}, 'public', 'CREATE') AS migrator_public_create,
          has_schema_privilege(${migrationRole}, 'drizzle', 'CREATE') AS migrator_drizzle_create,
          has_schema_privilege(${migrationRole}, 'steward_rls', 'CREATE') AS migrator_rls_create,
          has_schema_privilege(${migrationRole}, 'steward_bootstrap', 'CREATE') AS migrator_bootstrap_create,
          EXISTS (
            SELECT 1 FROM pg_namespace namespace
            WHERE namespace.nspname NOT IN (
              'public', 'drizzle', 'steward_rls', 'steward_bootstrap',
              'pg_catalog', 'information_schema'
            )
              AND namespace.nspname !~ '^pg_(toast|temp|toast_temp)'
              AND has_schema_privilege(${migrationRole}, namespace.nspname, 'CREATE')
          ) AS migrator_other_schema_create,
          (
            SELECT count(*)::int
            FROM pg_class relation
            JOIN pg_namespace namespace ON namespace.oid = relation.relnamespace
            JOIN pg_roles owner ON owner.oid = relation.relowner
            WHERE namespace.nspname IN ('public', 'drizzle')
              AND relation.relkind IN ('r', 'p', 'S')
              AND owner.rolname <> ${migrationRole}
          ) AS wrong_relation_owner_count
      `;
      expect(schemaBoundary).toEqual({
        app_schema_create: false,
        platform_schema_create: false,
        public_schema_create: false,
        migrator_public_create: true,
        migrator_drizzle_create: true,
        migrator_rls_create: true,
        migrator_bootstrap_create: false,
        migrator_other_schema_create: false,
        wrong_relation_owner_count: 0,
      });
      const appReadinessDb = postgres(appDatabaseUrl(), { max: 1 });
      try {
        const [readiness] = await appReadinessDb<{ migration_created_at: number }[]>`
          SELECT MAX(created_at) AS migration_created_at
          FROM drizzle.__drizzle_migrations
        `;
        expect(Number(readiness?.migration_created_at)).toBeGreaterThan(0);
        let deniedError: unknown;
        try {
          await appReadinessDb`
            DELETE FROM drizzle.__drizzle_migrations
            WHERE false
          `;
        } catch (error) {
          deniedError = error;
        }
        expect(deniedError).toBeInstanceOf(Error);
        expect((deniedError as Error).message).toMatch(/permission denied/i);
      } finally {
        await appReadinessDb.end();
      }
      const [platformRlsPrivileges] = await db<
        {
          schema_usage: boolean;
          tenant_id_execute: boolean;
          user_id_execute: boolean;
          audit_sequence_usage: boolean;
          other_sequence_usage: boolean;
          default_sequence_grant: boolean;
        }[]
      >`
        SELECT
          has_schema_privilege(${platformRole}, 'steward_rls', 'USAGE') AS schema_usage,
          has_function_privilege(${platformRole}, 'steward_rls.tenant_id()', 'EXECUTE') AS tenant_id_execute,
          has_function_privilege(${platformRole}, 'steward_rls.user_id()', 'EXECUTE') AS user_id_execute,
          has_sequence_privilege(${platformRole}, 'public.audit_events_id_seq', 'USAGE,SELECT') AS audit_sequence_usage,
          has_sequence_privilege(${platformRole}, 'public.audit_checkpoints_id_seq', 'USAGE') AS other_sequence_usage,
          EXISTS (
            SELECT 1
            FROM pg_default_acl defaults
            CROSS JOIN LATERAL aclexplode(COALESCE(defaults.defaclacl, '{}'::aclitem[])) privilege
            JOIN pg_roles granted_role ON granted_role.oid = privilege.grantee
            WHERE defaults.defaclobjtype = 'S' AND granted_role.rolname = ${platformRole}
          ) AS default_sequence_grant
      `;
      expect(platformRlsPrivileges).toEqual({
        schema_usage: true,
        tenant_id_execute: true,
        user_id_execute: false,
        audit_sequence_usage: true,
        other_sequence_usage: false,
        default_sequence_grant: false,
      });

      await runOperatorScript("rls-activate.sql");
      const [activated] = await db<{ enabled: number; forced: number; maintenance: number }[]>`
        SELECT
          count(DISTINCT c.oid) FILTER (WHERE c.relrowsecurity)::int AS enabled,
          count(DISTINCT c.oid) FILTER (WHERE c.relforcerowsecurity)::int AS forced,
          count(*) FILTER (WHERE p.polname = 'steward_migration_maintenance')::int AS maintenance
        FROM pg_policy p
        JOIN pg_class c ON c.oid = p.polrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND p.polname LIKE 'steward_%'
      `;
      expect(activated).toEqual({ enabled: 84, forced: 84, maintenance: 84 });
      const [maintenanceBoundary] = await db<{ wrong_role_count: number }[]>`
        SELECT count(*)::int AS wrong_role_count
        FROM pg_policy policy
        WHERE policy.polname = 'steward_migration_maintenance'
          AND policy.polroles <> ARRAY[(SELECT oid FROM pg_roles WHERE rolname = ${migrationRole})]
      `;
      expect(maintenanceBoundary?.wrong_role_count).toBe(0);

      const restrictedMigrator = postgres(migrationDatabaseUrl(), { max: 1 });
      try {
        for (const forbiddenSql of [
          `CREATE DATABASE forbidden_${suffix}`,
          `CREATE ROLE forbidden_${suffix}`,
          "CREATE EXTENSION hstore SCHEMA public",
        ]) {
          let forbiddenError: unknown;
          try {
            await restrictedMigrator.unsafe(forbiddenSql);
          } catch (error) {
            forbiddenError = error;
          }
          expect(forbiddenError).toBeInstanceOf(Error);
        }
      } finally {
        await restrictedMigrator.end();
      }

      // The same bootstrap and activation scripts run in both readiness modes.
      const app = createDb(appDatabaseUrl());
      try {
        await assertRlsDeploymentSafety(app.db, {
          expectedRole: appRole,
          expectedPlatformRole: platformRole,
          expectedMigrationRole: migrationRole,
          expectedBootstrapRole: definerRole,
          migrationReadinessMode: "steward-owned",
        });
      } finally {
        await app.client.end();
      }

      const startupPlatformKey = `rls-startup-platform-key-${suffix}`;
      const startupProof = await proveRestrictedApiStartupReadiness(startupPlatformKey);
      expect(startupProof.status).toBe("ready");
      expect(startupProof.checks?.database?.ok).toBe(true);
      expect(startupProof.checks?.migrations?.ok).toBe(true);
      expect(startupProof.checks?.pluginMigrations?.ok).toBe(true);
      expect(startupProof.checks?.rlsDeployment?.ok).toBe(true);
      expect(startupProof.checks?.authStores?.ok).toBe(true);

      const pluginLedgerRows = await db<
        { id: number; hash: string; created_at: string | number }[]
      >`
        SELECT id, hash, created_at
        FROM drizzle.__drizzle_migrations_plugin_capabilities
        ORDER BY id
      `;
      expect(pluginLedgerRows.length).toBeGreaterThan(1);
      await db`TRUNCATE drizzle.__drizzle_migrations_plugin_capabilities`;
      const missingPluginProof = await proveRestrictedApiStartupReadiness(
        `${startupPlatformKey}-missing`,
        503,
      );
      expect(missingPluginProof.status).toBe("not_ready");
      expect(missingPluginProof.checks?.database?.ok).toBe(true);
      expect(missingPluginProof.checks?.pluginMigrations?.ok).toBe(false);
      for (const row of pluginLedgerRows) {
        await db`
          INSERT INTO drizzle.__drizzle_migrations_plugin_capabilities(id, hash, created_at)
          VALUES (${row.id}, ${row.hash}, ${row.created_at})
        `;
      }
      const stalePluginRow = pluginLedgerRows.at(-1)!;
      await db`
        DELETE FROM drizzle.__drizzle_migrations_plugin_capabilities
        WHERE id = ${stalePluginRow.id}
      `;
      const stalePluginProof = await proveRestrictedApiStartupReadiness(
        `${startupPlatformKey}-stale`,
        503,
      );
      expect(stalePluginProof.status).toBe("not_ready");
      expect(stalePluginProof.checks?.database?.ok).toBe(true);
      expect(stalePluginProof.checks?.pluginMigrations?.ok).toBe(false);
      await db`
        INSERT INTO drizzle.__drizzle_migrations_plugin_capabilities(id, hash, created_at)
        VALUES (${stalePluginRow.id}, ${stalePluginRow.hash}, ${stalePluginRow.created_at})
      `;

      const refreshUserId = randomUUID();
      const sourceTenant = `source-${suffix}`;
      const targetTenant = `target-${suffix}`;
      const sourceHash = `source-hash-${suffix}`;
      await db`
        INSERT INTO public.tenants(id, name, api_key_hash) VALUES
          (${sourceTenant}, 'RLS source', ${`source-key-${suffix}`}),
          (${targetTenant}, 'RLS target', ${`target-key-${suffix}`})
      `;
      await db`
        INSERT INTO public.users(id, email) VALUES
          (${refreshUserId}::uuid, ${`${suffix}@example.test`})
      `;
      await db`
        INSERT INTO public.user_tenants(user_id, tenant_id, role) VALUES
          (${refreshUserId}::uuid, ${sourceTenant}, 'member'),
          (${refreshUserId}::uuid, ${targetTenant}, 'member')
      `;
      await db`
        INSERT INTO public.refresh_tokens(id, user_id, tenant_id, token_hash, expires_at)
        VALUES (${`source-id-${suffix}`}, ${refreshUserId}::uuid, ${sourceTenant}, ${sourceHash}, now() + interval '1 day')
      `;

      const deniedRotation = await db.begin(async (tx) => {
        await tx.unsafe(`SET LOCAL ROLE ${appRole}`);
        return tx`
          SELECT * FROM steward_bootstrap.auth_rotate_refresh_token(
            ${sourceHash}, ${targetTenant}, ${`denied-id-${suffix}`},
            ${`denied-hash-${suffix}`}, now() + interval '1 day'
          )
        `;
      });
      expect(deniedRotation).toHaveLength(0);

      const allowedRotation = await db.begin(async (tx) => {
        await tx.unsafe(`SET LOCAL ROLE ${appRole}`);
        await tx`SELECT set_config('steward.tenant_id', ${sourceTenant}, true)`;
        await tx`SELECT set_config('steward.user_id', ${refreshUserId}, true)`;
        return tx`
          SELECT * FROM steward_bootstrap.auth_rotate_refresh_token(
            ${sourceHash}, ${targetTenant}, ${`successor-id-${suffix}`},
            ${`successor-hash-${suffix}`}, now() + interval '1 day'
          )
        `;
      });
      expect(allowedRotation).toHaveLength(1);
      expect(allowedRotation[0]).toMatchObject({
        user_id: refreshUserId,
        tenant_id: targetTenant,
      });

      const soleOwnerId = randomUUID();
      await db`
        INSERT INTO public.users(id, email) VALUES
          (${soleOwnerId}::uuid, ${`sole-owner-${suffix}@example.test`})
      `;
      await db`
        INSERT INTO public.user_tenants(user_id, tenant_id, role)
        VALUES (${soleOwnerId}::uuid, ${sourceTenant}, 'owner')
      `;
      await expect(
        db.begin(async (tx) => {
          await tx.unsafe(`SET LOCAL ROLE ${appRole}`);
          await tx`SELECT set_config('steward.tenant_id', 'platform', true)`;
          await tx`
            SELECT * FROM steward_bootstrap.platform_set_user_deactivation(
              ${soleOwnerId}::uuid,
              true
            )
          `;
        }),
      ).rejects.toThrow(/permission denied/i);
      await expect(
        db.begin(async (tx) => {
          await tx.unsafe(`SET LOCAL ROLE ${platformRole}`);
          await tx`SELECT set_config('steward.tenant_id', 'platform', true)`;
          await tx`
            SELECT * FROM steward_bootstrap.platform_set_user_deactivation(
              ${soleOwnerId}::uuid,
              true
            )
          `;
        }),
      ).rejects.toThrow("Cannot deactivate the sole active tenant owner");

      const personalOwnerId = randomUUID();
      const personalTenant = `personal-${personalOwnerId}`;
      await db.begin(async (tx) => {
        await tx`
          INSERT INTO public.tenants(id, name, api_key_hash)
          VALUES (${personalTenant}, 'Personal lifecycle owner', ${`personal-key-${suffix}`})
        `;
        await tx`
          INSERT INTO public.users(id, email)
          VALUES (${personalOwnerId}::uuid, ${`personal-owner-${suffix}@example.test`})
        `;
        await tx`
          INSERT INTO public.user_tenants(user_id, tenant_id, role)
          VALUES (${personalOwnerId}::uuid, ${personalTenant}, 'owner')
        `;
      });
      const personalDeactivation = await db.begin(async (tx) => {
        await tx.unsafe(`SET LOCAL ROLE ${platformRole}`);
        await tx`SELECT set_config('steward.tenant_id', 'platform', true)`;
        return tx`
          SELECT user_id, deactivated_at
          FROM steward_bootstrap.platform_set_user_deactivation(
            ${personalOwnerId}::uuid,
            true
          )
        `;
      });
      expect(personalDeactivation).toHaveLength(1);
      expect(personalDeactivation[0]?.user_id).toBe(personalOwnerId);
      expect(personalDeactivation[0]?.deactivated_at).toBeInstanceOf(Date);

      // Since 0123 a malformed personal tenant cannot commit. Exercise both
      // wrappers before the deferred owner check, then complete the tenant.
      await db.begin(async (seed) => {
        const malformedOwnerId = randomUUID();
        const malformedExtraId = randomUUID();
        const malformedTenant = `personal-${malformedOwnerId}`;
        await seed`
          INSERT INTO public.tenants(id, name, api_key_hash)
          VALUES (
            ${malformedTenant},
            'Malformed personal tenant',
            ${`malformed-personal-${suffix}`}
          )
        `;
        await seed`
          INSERT INTO public.users(id, email)
          VALUES
            (${malformedOwnerId}::uuid, ${`malformed-owner-${suffix}@example.test`}),
            (${malformedExtraId}::uuid, ${`malformed-extra-${suffix}@example.test`})
        `;
        await seed`
          INSERT INTO public.refresh_tokens(id, user_id, tenant_id, token_hash, expires_at)
          VALUES (
            ${`malformed-personal-${suffix}`},
            ${malformedOwnerId},
            ${malformedTenant},
            ${`malformed-personal-refresh-${suffix}`},
            now() + interval '1 hour'
          )
        `;

        await expect(
          seed.savepoint(async (tx) => {
            await tx.unsafe(`SET LOCAL ROLE ${platformRole}`);
            await tx`SELECT set_config('steward.tenant_id', 'platform', true)`;
            await tx`
              SELECT *
              FROM steward_bootstrap.platform_set_user_deactivation(
                ${malformedOwnerId}::uuid,
                true
              )
            `;
          }),
        ).rejects.toThrow("Personal tenant membership invariant violated");

        await expect(
          seed.savepoint(async (tx) => {
            await tx.unsafe(`SET LOCAL ROLE ${platformRole}`);
            await tx`SELECT set_config('steward.tenant_id', 'platform', true)`;
            await tx`
              SELECT *
              FROM steward_bootstrap.platform_delete_user(${malformedOwnerId}::uuid)
            `;
          }),
        ).rejects.toThrow("Personal tenant membership invariant violated");

        const [unchangedUser] = await seed<{ deactivated_at: Date | null }[]>`
          SELECT deactivated_at
          FROM public.users
          WHERE id = ${malformedOwnerId}::uuid
        `;
        expect(unchangedUser?.deactivated_at).toBeNull();
        const [refreshEvidence] = await seed<{ count: number }[]>`
          SELECT count(*)::int AS count
          FROM public.refresh_tokens
          WHERE user_id = ${malformedOwnerId}
        `;
        expect(refreshEvidence?.count).toBe(1);
        await seed`
          INSERT INTO public.user_tenants(user_id, tenant_id, role)
          VALUES (${malformedOwnerId}::uuid, ${malformedTenant}, 'owner')
        `;
        for (const extraRole of ["member", "owner"] as const) {
          await expect(
            seed.savepoint(async (tx) => {
              await tx`
                INSERT INTO public.user_tenants(user_id, tenant_id, role)
                VALUES (${malformedExtraId}::uuid, ${malformedTenant}, ${extraRole})
              `;
            }),
          ).rejects.toThrow("Reserved tenant membership is immutable");
        }
      });

      const platformKey = `rls-platform-key-${suffix}`;
      const appRoleEvidence = await runCommand(
        ["bun", "run", "packages/api/src/__tests__/fixtures/rls-app-role-exercise.ts"],
        {
          DATABASE_URL: appDatabaseUrl(),
          DATABASE_DRIVER: "postgres-js",
          STEWARD_PLATFORM_DATABASE_URL: platformDatabaseUrl(),
          STEWARD_PLATFORM_DATABASE_ROLE: platformRole,
          NODE_ENV: "test",
          APP_URL: "https://steward.test",
          JWT_SECRET: `rls-jwt-secret-${suffix}-0123456789abcdef`,
          STEWARD_JWT_SECRET: `rls-jwt-secret-${suffix}-0123456789abcdef`,
          STEWARD_AUDIT_HMAC_KEY: "ab".repeat(32),
          STEWARD_DEFAULT_TENANT_KEY: defaultTenantKey,
          STEWARD_MASTER_PASSWORD: `rls-master-password-${suffix}`,
          STEWARD_PLATFORM_KEYS: platformKey,
          STEWARD_PLATFORM_KEY_SCOPES: JSON.stringify({ [platformKey]: ["platform:*"] }),
          STEWARD_RLS_TEST_TENANT: targetTenant,
          STEWARD_RLS_TEST_SUFFIX: suffix,
          STEWARD_REDIS_REQUIRED: "false",
          STEWARD_ALLOW_INSECURE_AUTH_STORES: "true",
          STEWARD_RETENTION_DEACTIVATED_USERS_DAYS: undefined,
          STEWARD_RETENTION_DEACTIVATED_USERS_DELETE_CONFIRMED: undefined,
        },
      );
      const evidenceLine = appRoleEvidence
        .trim()
        .split("\n")
        .findLast((line) => line.startsWith('{"ok":true'));
      expect(evidenceLine).toBeDefined();
      const evidence = JSON.parse(evidenceLine as string) as {
        ok: boolean;
        platformAuditActions: string[];
      };
      expect(evidence.ok).toBe(true);
      expect(evidence.platformAuditActions).toEqual([
        "user.deactivate",
        "user.deactivate.authorized",
      ]);

      await runOperatorScript("rls-rollback.sql");
      const [rolledBack] = await db<{ enabled: number; forced: number }[]>`
        SELECT
          count(*) FILTER (WHERE relrowsecurity)::int AS enabled,
          count(*) FILTER (WHERE relforcerowsecurity)::int AS forced
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relname IN (
          SELECT c2.relname FROM pg_policy p2 JOIN pg_class c2 ON c2.oid = p2.polrelid
          WHERE p2.polname LIKE 'steward_%'
        )
      `;
      expect(rolledBack).toEqual({ enabled: 0, forced: 0 });

      await runOperatorScript("rls-activate.sql");
      const rerun = await runCommand(
        [
          "bun",
          "-e",
          'import { runMigrations } from "./packages/db/src/migrate.ts"; console.log(JSON.stringify(await runMigrations()));',
        ],
        { DATABASE_URL: migrationDatabaseUrl() },
      );
      expect(rerun).toContain('"applied":[]');
    } finally {
      await db.end();
    }
  });
});
