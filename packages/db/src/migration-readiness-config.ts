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

/** Which migration readiness setting was rejected. Fixed values, never env text. */
export type MigrationReadinessConfigReason = "mode_required" | "mode_invalid" | "schema_required";

/** A rejected migration readiness configuration. Messages are fixed text. */
export class MigrationReadinessConfigError extends Error {
  readonly reason: MigrationReadinessConfigReason;
  constructor(reason: MigrationReadinessConfigReason, message: string) {
    super(message);
    this.name = "MigrationReadinessConfigError";
    this.reason = reason;
  }
}

export function resolveStewardMigrationReadinessConfig(
  env: ReadinessEnvironment = process.env,
): StewardMigrationReadinessConfig {
  const configuredMode = env.STEWARD_MIGRATION_READINESS_MODE?.trim();
  const skipsMigrations = env.SKIP_MIGRATIONS === "1" || env.SKIP_MIGRATIONS === "true";
  if (!configuredMode && env.NODE_ENV === "production" && skipsMigrations) {
    throw new MigrationReadinessConfigError(
      "mode_required",
      "Production SKIP_MIGRATIONS requires an explicit STEWARD_MIGRATION_READINESS_MODE",
    );
  }
  const mode = configuredMode || "drizzle";
  if (mode === "drizzle") return { mode };
  if (mode !== "steward-owned") {
    throw new MigrationReadinessConfigError(
      "mode_invalid",
      "STEWARD_MIGRATION_READINESS_MODE must be drizzle or steward-owned",
    );
  }
  const expectedSchema = env.STEWARD_CORE_REPAIR_EXPECTED_SCHEMA?.trim();
  if (expectedSchema !== "public" && expectedSchema !== "steward") {
    throw new MigrationReadinessConfigError(
      "schema_required",
      "STEWARD_CORE_REPAIR_EXPECTED_SCHEMA is required in steward-owned mode (public or steward)",
    );
  }
  return { mode, expectedSchema };
}
