import { assertRlsDeploymentSafety, type RlsReadinessEnv } from "@stwd/db";
import { redactedThrownDiagnostics } from "@stwd/shared";
import type { ReadinessCheck } from "./readiness";
import { decideRlsReadiness, type RlsReadinessRequest, rlsAuthorityKey } from "./rls-readiness";

export function rlsFailureCode(error: unknown): string {
  const { errorCode } = redactedThrownDiagnostics(error);
  return errorCode?.startsWith("RLS_") ? errorCode : "RLS_READINESS_CHECK_FAILED";
}

/**
 * Insert into a bounded map. Re-setting a retained key replaces it in place
 * (as the newest entry); only a new key at capacity evicts the oldest entry.
 */
export function retainBounded<K, V>(map: Map<K, V>, key: K, value: V, capacity: number): void {
  if (!map.delete(key) && map.size >= capacity) {
    const oldest = map.keys().next();
    if (!oldest.done) map.delete(oldest.value);
  }
  map.set(key, value);
}

// Bound retained authority keys and cache only allowlisted failure codes,
// never driver exceptions, database handles or request callbacks. Workers
// already coalesce checks and retain success in their isolate gate.
export function createRlsCatalogCache(successMs: number, now = Date.now) {
  const settled = new Map<string, { expires: number; code: string | null }>();
  const pending = new Map<string, Promise<void>>();
  function remember(key: string, ttl: number, code: string | null) {
    if (ttl) retainBounded(settled, key, { expires: now() + ttl, code }, 8);
  }
  return async (key: string, verify: () => Promise<void>) => {
    const hit = settled.get(key);
    if (hit && now() < hit.expires) {
      if (hit.code) throw Object.assign(new Error(hit.code), { code: hit.code });
      return;
    }
    settled.delete(key);
    let check = pending.get(key);
    if (!check) {
      check = Promise.resolve()
        .then(verify)
        .then(
          () => remember(key, successMs, null),
          (error: unknown) => {
            const code = rlsFailureCode(error);
            remember(key, 1_000, code);
            throw Object.assign(new Error(code), { code });
          },
        )
        .finally(() => pending.delete(key));
      pending.set(key, check);
    }
    return check;
  };
}

// This adapter sits behind the gate, so cached refusals still reject the
// gate promise and leave the authority unchecked, not ready. `now` is a
// test seam for the failure TTL; production uses the real clock.
export function createWorkerCatalogCheck(now = Date.now) {
  const check = createRlsCatalogCache(0, now);
  return (env: RlsReadinessEnv): typeof assertRlsDeploymentSafety =>
    (db, roles) => {
      const key = rlsAuthorityKey(
        env,
        env.DATABASE_URL?.trim() ?? "",
        roles,
        roles.migrationReadinessMode ?? "drizzle",
      );
      return check(key, () => assertRlsDeploymentSafety(db, roles));
    };
}

export function createRlsDeploymentProbe(now = Date.now) {
  const check = createRlsCatalogCache(5_000, now);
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
      const verify = request.assertReady ?? assertRlsDeploymentSafety;
      await check(key, () => verify(request.db(), { ...decision.roles, migrationReadinessMode }));
      return { rlsDeployment: { ok: true } };
    } catch (error) {
      return { rlsDeployment: { ok: false, error: rlsFailureCode(error) } };
    }
  };
}
