import type { DoctorCheck } from "./doctor";

async function loadPolicy() {
  const [rls, migrations, plugins] = await Promise.all([
    import("../../db/src/rls-readiness"),
    import("../../api/src/services/steward-release-readiness"),
    import("../../api/src/plugin-config"),
  ]);
  return { rls, migrations, plugins };
}

/** Static Bun deployment preflight. Env flags cannot install a getDb() override. */
export async function checkRlsDeploymentConfig(
  env: Record<string, string | undefined>,
  load = loadPolicy,
): Promise<DoctorCheck> {
  const name = "rls:deployment-config";
  const fail = (detail: string) => ({ name, ok: false, detail });
  let policy: Awaited<ReturnType<typeof loadPolicy>>;
  try {
    policy = await load();
  } catch {
    return fail("Cannot load the RLS policy; try `bun run build` in a Steward checkout");
  }
  const { rls, migrations, plugins } = policy;
  let decision: ReturnType<typeof rls.decideRlsReadiness>;
  try {
    decision = rls.decideRlsReadiness(env, { pgliteOverride: false });
  } catch (error) {
    if (!(error instanceof rls.RlsReadinessError)) return fail("RLS policy check failed");
    switch (error.code) {
      case "RLS_READINESS_PGLITE_WITHOUT_OVERRIDE":
        return fail("Unset STEWARD_DB_MODE=pglite and STEWARD_PGLITE_MEMORY=true for Postgres");
      case "RLS_READINESS_DATABASE_URL_REQUIRED":
        return fail("DATABASE_URL is required for Postgres");
      default:
        return fail(
          "Set STEWARD_APP_DATABASE_ROLE, STEWARD_PLATFORM_DATABASE_ROLE, STEWARD_BOOTSTRAP_DATABASE_ROLE and STEWARD_MIGRATION_DATABASE_ROLE",
        );
    }
  }
  if (decision.kind === "check") {
    // assertRlsDeploymentSafety checks identifiers before SQL and rejects
    // self-membership between these authorities in its catalog query.
    const roles = Object.values(decision.roles);
    if (
      new Set(roles).size !== roles.length ||
      roles.some((role) => !/^[A-Za-z_][A-Za-z0-9_$-]{0,62}$/.test(role))
    ) {
      return fail("Use four distinct database role names matching [A-Za-z_][A-Za-z0-9_$-]{0,62}");
    }
  }
  let config: ReturnType<typeof migrations.resolveStewardMigrationReadinessConfig>;
  try {
    config = migrations.resolveStewardMigrationReadinessConfig(env);
  } catch {
    return fail(
      "Check STEWARD_MIGRATION_READINESS_MODE (drizzle or steward-owned) and, for steward-owned, STEWARD_CORE_REPAIR_EXPECTED_SCHEMA (public or steward)",
    );
  }
  let enabledPlugins: ReturnType<typeof plugins.resolveEnabledPlugins>;
  try {
    enabledPlugins = plugins.resolveEnabledPlugins(env);
  } catch {
    return fail("Check STEWARD_PLUGINS for unknown or invalid plugin names");
  }
  try {
    migrations.assertStewardOwnedPluginMigrationReadiness(config, enabledPlugins);
  } catch {
    return fail("steward-owned migration readiness is incompatible with the enabled plugins");
  }
  const owned = config.mode === "steward-owned";
  if (owned && (env.STEWARD_DB_MODE === "pglite" || !env.DATABASE_URL)) {
    return fail("steward-owned migration readiness requires PostgreSQL");
  }
  if (
    (owned || decision.kind === "check") &&
    env.SKIP_MIGRATIONS !== "1" &&
    env.SKIP_MIGRATIONS !== "true"
  ) {
    return fail("Set SKIP_MIGRATIONS=1 and migrate out of band");
  }
  return {
    name,
    ok: true,
    detail:
      decision.kind === "check"
        ? "Configuration only; startup and /ready verify the RLS catalog"
        : "RLS enforcement skipped in development/test",
  };
}
