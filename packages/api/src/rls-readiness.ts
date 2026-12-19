/**
 * The RLS readiness gate every API runtime goes through: Bun startup and
 * Workers (per request and init). The env policy lives in `@stwd/db`
 * (`decideRlsReadiness`) so the proxy shares it without importing the API.
 *
 * Cache, per authority (driver, URL, the four roles, migration readiness
 * mode): concurrent callers share one in-flight check, a failed check is
 * evicted so the next caller retries, and success is sticky for the isolate.
 * At most `maxAuthorities` authorities are held (checking or ready); a new
 * authority past the cap is refused with a typed error, never served.
 *
 * Modeled by packages/invariants/quint/rls_readiness.qnt.
 */
import {
  assertRlsDeploymentSafety,
  decideRlsReadiness,
  type RlsReadinessDecision,
  type RlsReadinessEnv,
  RlsReadinessError,
  type RlsRoleExpectations,
  rlsReadinessFault,
} from "@stwd/db";

export {
  decideRlsReadiness,
  type RlsReadinessCode,
  type RlsReadinessDecision,
  RlsReadinessError,
  rlsReadinessEnforced,
} from "@stwd/db";

export type MigrationReadinessMode = "drizzle" | "steward-owned";
type AssertReady = typeof assertRlsDeploymentSafety;
type ReadinessDb = Parameters<AssertReady>[0];
export type RlsAuthorityStatus = "unchecked" | "checking" | "ready";

export function rlsAuthorityKey(
  env: RlsReadinessEnv,
  databaseUrl: string,
  roles: RlsRoleExpectations,
  mode: MigrationReadinessMode,
): string {
  const url = rlsReadinessFault() === "authority_key_ignores_url" ? "" : databaseUrl;
  return [
    env.DATABASE_DRIVER?.trim().toLowerCase() ?? "",
    url,
    roles.expectedRole,
    roles.expectedPlatformRole,
    roles.expectedBootstrapRole,
    roles.expectedMigrationRole,
    mode,
  ].join("\n");
}

export interface RlsReadinessRequest {
  /** True only when the embedded entry installed PGlite behind getDb(). */
  pgliteOverride: boolean;
  /** Resolved lazily, only when a catalog check actually starts. */
  db: () => ReadinessDb;
  migrationReadinessMode?: MigrationReadinessMode;
  assertReady?: AssertReady;
}

export interface RlsReadinessGate {
  ensure(env: RlsReadinessEnv, request: RlsReadinessRequest): Promise<RlsReadinessDecision>;
  status(env: RlsReadinessEnv, mode?: MigrationReadinessMode): RlsAuthorityStatus;
  reset(): void;
}

export function createRlsReadinessGate(options: { maxAuthorities: number }): RlsReadinessGate {
  const entries = new Map<string, { ready: Promise<void>; settled: boolean }>();
  const keyFor = (env: RlsReadinessEnv, mode: MigrationReadinessMode) => {
    const decision = decideRlsReadiness(env, { pgliteOverride: false });
    return decision.kind === "check"
      ? rlsAuthorityKey(env, decision.databaseUrl, decision.roles, mode)
      : null;
  };
  return {
    async ensure(env, request) {
      const decision = decideRlsReadiness(env, { pgliteOverride: request.pgliteOverride });
      if (decision.kind === "skip") return decision;
      const mode = request.migrationReadinessMode ?? "drizzle";
      const key = rlsAuthorityKey(env, decision.databaseUrl, decision.roles, mode);
      const fault = rlsReadinessFault();
      let entry = entries.get(key);
      if (!entry || (fault === "duplicate_check" && !entry.settled)) {
        if (!entry && entries.size >= options.maxAuthorities) {
          throw new RlsReadinessError("RLS_READINESS_AUTHORITY_CACHE_EXHAUSTED");
        }
        const assertReady = request.assertReady ?? assertRlsDeploymentSafety;
        const created: { ready: Promise<void>; settled: boolean } = {
          ready: Promise.resolve(),
          settled: false,
        };
        created.ready = Promise.resolve()
          .then(() =>
            assertReady(request.db(), { ...decision.roles, migrationReadinessMode: mode }),
          )
          .then(
            () => {
              created.settled = true;
            },
            (error: unknown) => {
              if (fault === "cache_failure_as_success") {
                entries.set(key, { ready: Promise.resolve(), settled: true });
              } else if (entries.get(key) === created) {
                entries.delete(key);
              }
              throw error;
            },
          );
        entries.set(key, created);
        entry = created;
      }
      if (fault === "serve_before_ready" && !entry.settled) {
        entry.ready.catch(() => undefined);
        return decision;
      }
      await entry.ready;
      return decision;
    },
    status(env, mode = "drizzle") {
      let key: string | null = null;
      try {
        key = keyFor(env, mode);
      } catch {
        // A refused configuration has no authority to report.
      }
      const entry = key === null ? undefined : entries.get(key);
      return entry === undefined ? "unchecked" : entry.settled ? "ready" : "checking";
    },
    reset() {
      entries.clear();
    },
  };
}
