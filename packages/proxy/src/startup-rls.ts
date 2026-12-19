import {
  assertRlsDeploymentSafety,
  decideRlsReadiness,
  MigrationReadinessConfigError,
  type RlsReadinessCode,
  RlsReadinessError,
  resolveStewardMigrationReadinessConfig,
} from "@stwd/db";

type StartupDatabase = { execute(query: unknown): Promise<unknown> };

// Name the rejected setting with a fixed code, never the resolver's message.
const MIGRATION_CONFIG_CODES = {
  mode_required: "RLS_READINESS_MIGRATION_CONFIG_MODE_REQUIRED",
  mode_invalid: "RLS_READINESS_MIGRATION_CONFIG_MODE_INVALID",
  schema_required: "RLS_READINESS_MIGRATION_CONFIG_SCHEMA_REQUIRED",
} as const satisfies Record<MigrationReadinessConfigError["reason"], RlsReadinessCode>;

export function migrationConfigFailureCode(error: unknown): RlsReadinessCode {
  return error instanceof MigrationReadinessConfigError
    ? MIGRATION_CONFIG_CODES[error.reason]
    : "RLS_READINESS_MIGRATION_CONFIG_INVALID";
}

export async function assertProxyRlsReady(
  db: StartupDatabase,
  environment: NodeJS.ProcessEnv = process.env,
  assertSafety: typeof assertRlsDeploymentSafety = assertRlsDeploymentSafety,
): Promise<void> {
  let mode: ReturnType<typeof resolveStewardMigrationReadinessConfig>["mode"];
  try {
    ({ mode } = resolveStewardMigrationReadinessConfig(environment));
  } catch (error) {
    throw new RlsReadinessError(migrationConfigFailureCode(error));
  }
  const decision = decideRlsReadiness(environment, { pgliteOverride: false });
  if (decision.kind === "skip") return;
  // Mirror Bun's pre-listen RLS budget. The entrypoint exits on rejection;
  // timeout never permits a late catalog success to start the listener.
  const timeoutMs = Number(
    environment.STEWARD_STARTUP_RLS_TIMEOUT_MS?.trim() ||
      environment.STEWARD_STARTUP_PHASE_TIMEOUT_MS?.trim() ||
      30_000,
  );
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > 2_147_483_647) {
    throw new RlsReadinessError("RLS_READINESS_TIMEOUT_INVALID");
  }
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new RlsReadinessError("RLS_READINESS_TIMEOUT")), timeoutMs);
      }),
      assertSafety(db, { ...decision.roles, migrationReadinessMode: mode }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}
