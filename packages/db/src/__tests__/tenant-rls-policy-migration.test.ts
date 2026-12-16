import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { readFile } from "node:fs/promises";
import { createPGLiteDb } from "../pglite";

// Tables created after the 0111 policy gate enable (never force) RLS in their
// own migration; rls-activate.sql adds FORCE for the whole inventory.
const POST_GATE_ENABLED_TABLES = new Set([
  "application_principals",
  "application_proposals",
  "delegation_budget_reservations",
  "delegation_grants",
  "safe_accounts",
  "safe_proposals",
  "spend_attempts",
  "trade_order_recoveries",
]);

describe("0111 tenant RLS policy installation", () => {
  let client: Awaited<ReturnType<typeof createPGLiteDb>>["client"];

  beforeAll(async () => {
    ({ client } = await createPGLiteDb("memory://"));
  });

  afterAll(async () => {
    await client.close();
  });

  test("installs the complete policy surface and activates post-gate tables", async () => {
    const policies = await client.query<{
      relname: string;
      polname: string;
      relrowsecurity: boolean;
      relforcerowsecurity: boolean;
    }>(`
      SELECT c.relname, p.polname, c.relrowsecurity, c.relforcerowsecurity
      FROM pg_policy p
      JOIN pg_class c ON c.oid = p.polrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'public' AND p.polname LIKE 'steward_%'
      ORDER BY c.relname, p.polname
    `);
    expect(policies.rows).toHaveLength(83);
    expect(
      policies.rows
        .filter((row) => !POST_GATE_ENABLED_TABLES.has(row.relname))
        .every((row) => !row.relrowsecurity && !row.relforcerowsecurity),
    ).toBe(true);
    expect(
      policies.rows
        .filter((row) => POST_GATE_ENABLED_TABLES.has(row.relname))
        .map((row) => ({
          relname: row.relname,
          rls: row.relrowsecurity,
          forced: row.relforcerowsecurity,
        })),
    ).toEqual([
      { relname: "application_principals", rls: true, forced: false },
      { relname: "application_proposals", rls: true, forced: false },
      { relname: "delegation_budget_reservations", rls: true, forced: false },
      { relname: "delegation_grants", rls: true, forced: false },
      { relname: "safe_accounts", rls: true, forced: false },
      { relname: "safe_proposals", rls: true, forced: false },
      { relname: "spend_attempts", rls: true, forced: false },
      { relname: "trade_order_recoveries", rls: true, forced: false },
    ]);
    expect(
      policies.rows.filter((row) => row.relname === "approval_queue").map((row) => row.polname),
    ).toEqual(["steward_tenant_derived", "steward_tenant_direct"]);
    expect(
      policies.rows
        .filter((row) => row.relname === "user_push_subscriptions")
        .map((row) => row.polname),
    ).toEqual(["steward_global_user_subscription", "steward_tenant_subscription"]);
  });

  test("bootstrap functions are fixed-shape SECURITY DEFINER functions with safe search paths", async () => {
    const functions = await client.query<{
      proname: string;
      prosecdef: boolean;
      proconfig: string[] | null;
    }>(`
      SELECT p.proname, p.prosecdef, p.proconfig
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
      WHERE n.nspname = 'steward_bootstrap'
      ORDER BY p.proname
    `);
    expect(functions.rows.map((row) => row.proname)).toEqual([
      "agent_subject",
      "agent_tenant_subject",
      "app_client_subject",
      "auth_app_clients_subject",
      "auth_refresh_subject",
      "auth_rotate_refresh_token",
      "auth_sso_discovery_subject",
      "auth_sso_domain_subject",
      "auth_tenant_config_subject",
      "auth_tenant_subject",
      "ensure_default_membership",
      "ensure_default_tenant",
      "ensure_platform_tenant",
      "ensure_system_tenant",
      "platform_delete_user",
      "platform_personal_tenant_delete",
      "platform_provision_user",
      "platform_revoke_user_refresh_tokens",
      "platform_set_user_deactivation",
      "platform_stats",
      "platform_tenants",
      "platform_user_identity",
      "platform_user_tenant_ids",
      "retention_delete_deactivated_users",
      "session_subject",
      "tenant_api_key_subject",
      "tenant_ids_for_internal_job",
      "tenant_set_user_deactivation",
      "user_token_revocation_subject",
    ]);
    expect(functions.rows.every((row) => row.prosecdef)).toBe(true);
    expect(functions.rows.every((row) => row.proconfig?.includes("search_path=pg_catalog"))).toBe(
      true,
    );
  });

  test("default bootstrap tolerates an occupied empty placeholder without aliasing it", async () => {
    await client.query(`
      INSERT INTO tenants(id, name, api_key_hash)
      VALUES ('fixture-empty-key', 'Fixture', '')
    `);
    await client.query(`SELECT steward_bootstrap.ensure_default_tenant('')`);
    const absent = await client.query<{ id: string }>(
      `SELECT id FROM tenants WHERE id = 'default'`,
    );
    expect(absent.rows).toEqual([]);

    await client.query(`SELECT steward_bootstrap.ensure_default_tenant('configured-default-key')`);
    const [created] = (
      await client.query<{ id: string; api_key_hash: string }>(
        `SELECT id, api_key_hash FROM tenants WHERE id = 'default'`,
      )
    ).rows;
    expect(created).toEqual({ id: "default", api_key_hash: "configured-default-key" });
    await expect(
      client.query(`SELECT steward_bootstrap.ensure_default_tenant('wrong-key')`),
    ).rejects.toThrow("DEFAULT_TENANT_API_KEY_MISMATCH");
  });

  test("operator scripts require no-bypass app/migration roles and atomic activation/rollback", async () => {
    const scripts = new URL("../../../../scripts/postgres/", import.meta.url);
    const bootstrap = await readFile(new URL("rls-bootstrap.sql", scripts), "utf8");
    const activate = await readFile(new URL("rls-activate.sql", scripts), "utf8");
    const rollback = await readFile(new URL("rls-rollback.sql", scripts), "utf8");
    const inventory = await readFile(new URL("rls-policy-inventory.sql", scripts), "utf8");
    const functionManifest = await readFile(new URL("rls-function-manifest.sql", scripts), "utf8");
    expect(bootstrap).toContain("NOINHERIT NOREPLICATION NOBYPASSRLS");
    expect(bootstrap).toContain(
      "app, platform, migration-maintenance, and definer roles must be distinct",
    );
    expect(bootstrap).toContain("app role must not inherit or assume migration role");
    expect(bootstrap).toContain("app role must not inherit or assume platform role");
    expect(bootstrap).toContain(
      "REVOKE ALL ON ALL FUNCTIONS IN SCHEMA steward_bootstrap FROM PUBLIC",
    );
    expect(bootstrap).toContain("REVOKE ALL ON FUNCTION %s FROM %I");
    expect(bootstrap).toContain("SEC-169 bootstrap SECURITY DEFINER inventory drift");
    expect(bootstrap).toContain("steward_bootstrap.agent_subject(text,text,text), ");
    expect(bootstrap).toContain("steward_bootstrap.platform_user_tenant_ids(uuid), ");
    expect(bootstrap).not.toContain("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA steward_bootstrap");
    expect(bootstrap).toContain(
      "to_regprocedure('public.steward_lock_personal_lifecycle(uuid,text,boolean)')",
    );
    expect(bootstrap).toContain(
      "GRANT EXECUTE ON FUNCTION public.steward_lock_personal_lifecycle(uuid,text,boolean) TO %I, %I",
    );
    expect(bootstrap).toContain("platform_set_user_deactivation(uuid,boolean)");
    expect(activate).toContain(
      "steward_bootstrap.tenant_set_user_deactivation(text,uuid,uuid,boolean)",
    );
    expect(functionManifest).toContain(
      "'steward_bootstrap.tenant_set_user_deactivation(text,uuid,uuid,boolean)'",
    );
    expect(bootstrap).toContain("BEGIN;");
    expect(bootstrap).toContain("COMMIT;");
    expect(inventory).toContain("core 81/83 and optional capabilities 0/0 or 4/4");
    expect(inventory).toContain("rls-policy-manifest.sql");
    expect(inventory).toContain("pg_get_expr");
    expect(activate).toContain("\\ir rls-policy-inventory.sql");
    expect(activate).toContain("'schema:drizzle:USAGE:false'");
    expect(activate).toContain("__drizzle_migrations_plugin\\_%");
    expect(rollback).toContain("\\ir rls-policy-inventory.sql");
    expect(activate).toContain("ENABLE ROW LEVEL SECURITY");
    expect(activate).toContain("FORCE ROW LEVEL SECURITY");
    expect(activate).toContain("steward_migration_maintenance");
    expect(activate).toContain("SEC-169 personal lifecycle lock semantic manifest drift");
    expect(activate).toContain("SEC-169 personal lifecycle lock ACL manifest drift");
    expect(activate).toContain("fa9e1a06071746fd3b29dbc4db3706ad");
    for (const helper of [
      "steward_is_authoritative_wallet_identity(text,text,text,text)",
      "steward_is_authoritative_wallet_tenant_owner(text,uuid)",
      "steward_is_reserved_tenant_id(text)",
      "steward_reserved_tenant_kind(text)",
    ]) {
      expect(activate).toContain(`function:${helper}:EXECUTE:false`);
    }
    expect(rollback).toContain("NO FORCE ROW LEVEL SECURITY");
    expect(rollback).toContain("DISABLE ROW LEVEL SECURITY");
  });
});
