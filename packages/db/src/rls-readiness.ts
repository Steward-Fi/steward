/**
 * RLS deployment readiness policy, shared by every runtime that serves tenant
 * data (Bun API, Cloudflare Workers, and the proxy). It decides whether the
 * catalog check in `rls-deployment-safety.ts` must run, never runs the check
 * itself, and reads only the env record it is given.
 *
 * Modeled by packages/invariants/quint/rls_readiness.qnt.
 */

export const RLS_READINESS_CODES = [
  "RLS_READINESS_MIGRATION_CONFIG_INVALID",
  "RLS_READINESS_MIGRATION_CONFIG_MODE_REQUIRED",
  "RLS_READINESS_MIGRATION_CONFIG_MODE_INVALID",
  "RLS_READINESS_MIGRATION_CONFIG_SCHEMA_REQUIRED",
  "RLS_READINESS_TIMEOUT_INVALID",
  "RLS_READINESS_TIMEOUT",
  "RLS_READINESS_ROLES_REQUIRED",
  "RLS_READINESS_DATABASE_URL_REQUIRED",
  "RLS_READINESS_PGLITE_WITHOUT_OVERRIDE",
  "RLS_READINESS_AUTHORITY_CACHE_EXHAUSTED",
] as const;
export type RlsReadinessCode = (typeof RLS_READINESS_CODES)[number];

/** A readiness refusal. The message is the code, so it never carries config values. */
export class RlsReadinessError extends Error {
  readonly code: RlsReadinessCode;
  constructor(code: RlsReadinessCode) {
    super(code);
    this.name = "RlsReadinessError";
    this.code = code;
  }
}

export type RlsReadinessEnv = Readonly<Record<string, string | undefined>>;

export interface RlsRoleExpectations {
  expectedRole: string;
  expectedPlatformRole: string;
  expectedBootstrapRole: string;
  expectedMigrationRole: string;
}

export type RlsReadinessDecision =
  | { kind: "skip"; reason: "embedded" | "unenforced-env" }
  | { kind: "check"; databaseUrl: string; roles: RlsRoleExpectations };

/** Replay-only regressions; see `__setRlsReadinessFaultForTests`. */
export type RlsReadinessFault =
  | "cache_failure_as_success"
  | "skip_pglite_mode_without_override"
  | "unknown_env_not_enforced"
  | "serve_before_ready"
  | "authority_key_ignores_url"
  | "duplicate_check";

let fault: RlsReadinessFault | null = null;

/** Mutant seam for the ITF replay. Refused unless NODE_ENV is exactly "test". */
export function __setRlsReadinessFaultForTests(next: RlsReadinessFault | null): void {
  if (process.env.NODE_ENV !== "test") throw new Error("RLS readiness fault seam is test-only");
  fault = next;
}
export function rlsReadinessFault(): RlsReadinessFault | null {
  return fault;
}

/**
 * Enforce for everything except an explicit development or test NODE_ENV.
 * Unset, empty, unknown, differently cased, or padded values are enforced.
 */
export function rlsReadinessEnforced(env: RlsReadinessEnv): boolean {
  if (fault === "unknown_env_not_enforced") return env.NODE_ENV === "production";
  return env.NODE_ENV !== "development" && env.NODE_ENV !== "test";
}

/** Whether the env asks for PGlite (the same keys the request paths read). */
export function rlsPgliteRequested(env: RlsReadinessEnv): boolean {
  return env.STEWARD_DB_MODE === "pglite" || env.STEWARD_PGLITE_MEMORY === "true";
}

/**
 * One decision for every runtime. `pgliteOverride` is true only when the
 * embedded entry has installed PGlite behind getDb(); PGlite env flags alone
 * never skip the check, because getDb() would still open Postgres.
 */
export function decideRlsReadiness(
  env: RlsReadinessEnv,
  options: { pgliteOverride: boolean },
): RlsReadinessDecision {
  if (options.pgliteOverride) return { kind: "skip", reason: "embedded" };
  if (!rlsReadinessEnforced(env)) return { kind: "skip", reason: "unenforced-env" };
  if (rlsPgliteRequested(env)) {
    if (fault === "skip_pglite_mode_without_override") return { kind: "skip", reason: "embedded" };
    throw new RlsReadinessError("RLS_READINESS_PGLITE_WITHOUT_OVERRIDE");
  }
  const databaseUrl = env.DATABASE_URL?.trim();
  if (!databaseUrl) throw new RlsReadinessError("RLS_READINESS_DATABASE_URL_REQUIRED");
  const expectedRole = env.STEWARD_APP_DATABASE_ROLE?.trim();
  const expectedPlatformRole = env.STEWARD_PLATFORM_DATABASE_ROLE?.trim();
  const expectedBootstrapRole = env.STEWARD_BOOTSTRAP_DATABASE_ROLE?.trim();
  const expectedMigrationRole = env.STEWARD_MIGRATION_DATABASE_ROLE?.trim();
  if (!expectedRole || !expectedPlatformRole || !expectedBootstrapRole || !expectedMigrationRole) {
    throw new RlsReadinessError("RLS_READINESS_ROLES_REQUIRED");
  }
  return {
    kind: "check",
    databaseUrl,
    roles: { expectedRole, expectedPlatformRole, expectedBootstrapRole, expectedMigrationRole },
  };
}
