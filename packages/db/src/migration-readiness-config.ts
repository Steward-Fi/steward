import type { StewardReleaseSchema } from "./steward-release-readiness";

export type StewardMigrationReadinessConfig =
  | { mode: "drizzle" }
  | { mode: "steward-owned"; expectedSchema: StewardReleaseSchema };

type ReadinessEnvironment = {
  NODE_ENV?: string;
  SKIP_MIGRATIONS?: string;
  STEWARD_MIGRATION_READINESS_MODE?: string;
  STEWARD_CORE_REPAIR_EXPECTED_SCHEMA?: string;
};

export function resolveStewardMigrationReadinessConfig(
  env: ReadinessEnvironment = process.env,
): StewardMigrationReadinessConfig {
  const configuredMode = env.STEWARD_MIGRATION_READINESS_MODE?.trim();
  const skipsMigrations = env.SKIP_MIGRATIONS === "1" || env.SKIP_MIGRATIONS === "true";
  if (!configuredMode && env.NODE_ENV === "production" && skipsMigrations) {
    throw new Error(
      "Production SKIP_MIGRATIONS requires an explicit STEWARD_MIGRATION_READINESS_MODE",
    );
  }
  const mode = configuredMode || "drizzle";
  if (mode === "drizzle") return { mode };
  if (mode !== "steward-owned") {
    throw new Error("STEWARD_MIGRATION_READINESS_MODE must be drizzle or steward-owned");
  }
  const expectedSchema = env.STEWARD_CORE_REPAIR_EXPECTED_SCHEMA?.trim();
  if (expectedSchema !== "public" && expectedSchema !== "steward") {
    throw new Error(
      "STEWARD_CORE_REPAIR_EXPECTED_SCHEMA is required in steward-owned mode (public or steward)",
    );
  }
  return { mode, expectedSchema };
}
