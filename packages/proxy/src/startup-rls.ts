import {
  assertRlsDeploymentSafety,
  decideRlsReadiness,
  RlsReadinessError,
  resolveStewardMigrationReadinessConfig,
} from "@stwd/db";

type StartupDatabase = { execute(query: unknown): Promise<unknown> };

export async function assertProxyRlsReady(
  db: StartupDatabase,
  environment: NodeJS.ProcessEnv = process.env,
  assertSafety: typeof assertRlsDeploymentSafety = assertRlsDeploymentSafety,
): Promise<void> {
  const decision = decideRlsReadiness(environment, { pgliteOverride: false });
  if (decision.kind === "skip") return;
  const { mode } = resolveStewardMigrationReadinessConfig(environment);
  // Mirror Bun's pre-listen RLS budget. The entrypoint exits on rejection;
  // timeout never permits a late catalog success to start the listener.
  const timeoutMs = Number(
    environment.STEWARD_STARTUP_RLS_TIMEOUT_MS?.trim() ||
      environment.STEWARD_STARTUP_PHASE_TIMEOUT_MS?.trim() ||
      30_000,
  );
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > 2_147_483_647) {
    throw new Error("Invalid RLS startup timeout");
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
