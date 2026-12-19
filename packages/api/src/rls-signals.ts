import { assertRlsDeploymentSafety, type RlsReadinessEnv } from "@stwd/db";
import { redactedThrownDiagnostics } from "@stwd/shared";
import type { ReadinessCheck } from "./readiness";
import { decideRlsReadiness, type RlsReadinessRequest, rlsAuthorityKey } from "./rls-readiness";

export function rlsFailureCode(error: unknown): string {
  const { errorCode } = redactedThrownDiagnostics(error);
  return errorCode?.startsWith("RLS_") ? errorCode : "RLS_READINESS_CHECK_FAILED";
}

// Public probes can overlap. Share the catalog walk only while in flight:
// a sticky startup success must never hide subsequent deployment drift.
export function createRlsDeploymentProbe() {
  const pending = new Map<string, Promise<void>>();
  return async (
    env: RlsReadinessEnv,
    request: RlsReadinessRequest,
  ): Promise<Record<string, ReadinessCheck>> => {
    try {
      const decision = decideRlsReadiness(env, request);
      if (decision.kind === "skip") return {};
      const migrationReadinessMode = request.migrationReadinessMode ?? "drizzle";
      const key = rlsAuthorityKey(
        env,
        decision.databaseUrl,
        decision.roles,
        migrationReadinessMode,
      );
      let check = pending.get(key);
      if (!check) {
        const verify = request.assertReady ?? assertRlsDeploymentSafety;
        check = Promise.resolve()
          .then(() => verify(request.db(), { ...decision.roles, migrationReadinessMode }))
          .finally(() => pending.delete(key));
        pending.set(key, check);
      }
      await check;
      return { rlsDeployment: { ok: true } };
    } catch (error) {
      return { rlsDeployment: { ok: false, error: rlsFailureCode(error) } };
    }
  };
}
