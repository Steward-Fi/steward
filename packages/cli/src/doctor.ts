import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { ApiError, StewardApiClient } from "./api";
import { describeSecret } from "./format";
import { institutionalChecks } from "./institutional";

export type DoctorCheck = {
  name: string;
  ok: boolean;
  detail: string;
  /** Passing check that still deserves operator attention. */
  warning?: boolean;
};

export type DoctorOptions = {
  strict?: boolean;
  /**
   * Institutional self-hosting profile. Adds static production invariants
   * (Postgres, key strength, explicit origins, pinned JWT, distributed rate
   * limits, explicit RPC) and fails the run on any violation. Without
   * `strict`, live API probes are skipped so this works as a pre-deploy gate
   * before the API is running.
   */
  institutional?: boolean;
  envPath?: string;
  api?: StewardApiClient;
};

type ReadyCheck = { ok?: unknown; required?: unknown; error?: unknown; detail?: unknown };
type ReadyResponse = {
  checks?: Record<string, ReadyCheck>;
};

function readyResponseFromError(error: unknown): ReadyResponse | null {
  if (!(error instanceof ApiError) || !error.body || typeof error.body !== "object") return null;
  const body = error.body as { checks?: unknown; data?: unknown };
  const candidate =
    body.checks !== undefined
      ? body
      : body.data && typeof body.data === "object"
        ? (body.data as { checks?: unknown })
        : null;
  return candidate && candidate.checks && typeof candidate.checks === "object"
    ? (candidate as ReadyResponse)
    : null;
}

function operationalDetail(check: ReadyCheck | undefined, fallback: string): string {
  if (!check) return fallback;
  if (typeof check.error === "string") return check.error;
  return check.detail === undefined
    ? check.ok === true
      ? "ok"
      : fallback
    : JSON.stringify(check.detail);
}

function parseEnv(path: string): Record<string, string> {
  if (!existsSync(path)) return {};
  const out: Record<string, string> = {};
  for (const line of readFileSync(path, "utf8").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const idx = trimmed.indexOf("=");
    if (idx <= 0) continue;
    out[trimmed.slice(0, idx)] = trimmed.slice(idx + 1).replace(/^'|'$/g, "");
  }
  return out;
}

function hasConfiguredPlatformScope(raw: string | undefined, required: string): boolean {
  if (!raw?.trim()) return false;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return false;
    return Object.values(parsed).some(
      (value) =>
        Array.isArray(value) &&
        value.every((scope) => typeof scope === "string") &&
        (value.includes(required) || value.includes("platform:*") || value.includes("*")),
    );
  } catch {
    return false;
  }
}

const RP_ID_PATTERN = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$/;

function isLoopbackHostname(hostname: string): boolean {
  return (
    hostname === "localhost" ||
    hostname === "127.0.0.1" ||
    hostname === "[::1]" ||
    hostname.endsWith(".localhost")
  );
}

function parsePublicUrl(value: string | undefined): URL | null {
  if (!value?.trim()) return null;
  try {
    return new URL(value.trim());
  } catch {
    return null;
  }
}

/**
 * Public origin settings (APP_URL, PASSKEY_ORIGIN, PASSKEY_RP_ID, EMAIL_FROM,
 * EMAIL_AUTH_REDIRECT_BASE_URL). Mirrors packages/api/src/config/public-origin.ts:
 * the API has no hosted-domain fallback, so in a production-like config an
 * unset value means the API refuses to boot. Outside production the API
 * derives loopback defaults, so unset values are reported as warnings.
 */
export function publicOriginChecks(
  env: Record<string, string | undefined>,
  productionLike: boolean,
): DoctorCheck[] {
  const problems: string[] = [];
  const defaulted: string[] = [];
  const notes: string[] = [];
  const set = (key: string) => Boolean(env[key]?.trim());
  const httpsProblem = (name: string, url: URL) =>
    url.protocol === "https:" || (url.protocol === "http:" && isLoopbackHostname(url.hostname))
      ? null
      : `${name} must be https`;

  const appUrl = parsePublicUrl(env.APP_URL);
  if (!set("APP_URL")) (productionLike ? problems : defaulted).push("APP_URL is not set");
  else if (!appUrl) problems.push("APP_URL is not an absolute URL");
  else if (productionLike) {
    const problem = httpsProblem("APP_URL", appUrl);
    if (problem) problems.push(problem);
  }

  const passkeyOrigin = parsePublicUrl(env.PASSKEY_ORIGIN);
  if (!set("PASSKEY_ORIGIN")) {
    (productionLike ? problems : defaulted).push("PASSKEY_ORIGIN is not set");
  } else if (
    !passkeyOrigin ||
    passkeyOrigin.origin !== env.PASSKEY_ORIGIN?.trim().replace(/\/$/, "")
  ) {
    problems.push("PASSKEY_ORIGIN must be a bare origin (scheme://host[:port])");
  } else if (productionLike) {
    const problem = httpsProblem("PASSKEY_ORIGIN", passkeyOrigin);
    if (problem) problems.push(problem);
  }

  const rpId = env.PASSKEY_RP_ID?.trim().toLowerCase();
  if (!rpId) {
    (productionLike ? problems : defaulted).push("PASSKEY_RP_ID is not set");
  } else if (!RP_ID_PATTERN.test(rpId)) {
    problems.push("PASSKEY_RP_ID must be a bare domain");
  } else {
    const host = (passkeyOrigin ?? appUrl)?.hostname.toLowerCase();
    if (host && host !== rpId && !host.endsWith(`.${rpId}`)) {
      problems.push("PASSKEY_RP_ID must equal the PASSKEY_ORIGIN host or a parent domain of it");
    }
  }

  if (!set("EMAIL_FROM")) {
    if (productionLike && set("RESEND_API_KEY")) {
      problems.push("EMAIL_FROM is not set but RESEND_API_KEY is");
    } else {
      defaulted.push("EMAIL_FROM is not set");
    }
  }

  if (set("EMAIL_AUTH_REDIRECT_BASE_URL")) {
    const redirect = parsePublicUrl(env.EMAIL_AUTH_REDIRECT_BASE_URL);
    if (!redirect) problems.push("EMAIL_AUTH_REDIRECT_BASE_URL is not an absolute URL");
    else if (appUrl && redirect.origin !== appUrl.origin) {
      notes.push(
        `EMAIL_AUTH_REDIRECT_BASE_URL sends email-login exchange codes to ${redirect.origin}, not the APP_URL origin`,
      );
    }
  }

  const detail =
    problems.length > 0
      ? `${problems.join("; ")}. There is no hosted-domain fallback: set these to domains you control.`
      : defaulted.length > 0
        ? `${defaulted.join("; ")}: the API uses loopback development defaults (production refuses to boot)`
        : notes.length > 0
          ? notes.join("; ")
          : "explicit APP_URL, passkey origin/RP ID, and mail sender";
  return [
    {
      name: "config:public-origin",
      ok: problems.length === 0,
      detail,
      ...(problems.length === 0 && (defaulted.length > 0 || notes.length > 0)
        ? { warning: true }
        : {}),
    },
  ];
}

export async function runDoctor(
  options: DoctorOptions = {},
): Promise<{ ok: boolean; checks: DoctorCheck[] }> {
  const env = { ...parseEnv(resolve(options.envPath ?? ".env")), ...process.env };
  const checks: DoctorCheck[] = [];
  const required = [
    "DATABASE_URL",
    "STEWARD_MASTER_PASSWORD",
    "STEWARD_JWT_SECRET",
    "STEWARD_EMAIL_CODE_SECRET",
    "STEWARD_EXECUTION_AUTH_SECRET",
    "STEWARD_KDF_SALT",
    "STEWARD_AUDIT_HMAC_KEY",
    "STEWARD_AUDIT_SIGNING_KEY",
  ];
  for (const key of required) {
    // detail reports ONLY presence + byte length — never any substring of the
    // secret value (see describeSecret).
    checks.push({ name: `env:${key}`, ok: Boolean(env[key]), detail: describeSecret(env[key]) });
  }
  checks.push({
    name: "audit:ed25519-key-format",
    ok:
      /^[0-9a-fA-F]{64}$/.test(env.STEWARD_AUDIT_SIGNING_KEY ?? "") ||
      (env.STEWARD_AUDIT_SIGNING_KEY ?? "").includes("BEGIN PRIVATE KEY"),
    detail: "expects PKCS#8 PEM or raw 32-byte hex seed",
  });
  checks.push(
    ...publicOriginChecks(env, env.NODE_ENV === "production" || options.institutional === true),
  );
  if (options.strict) {
    checks.push({
      name: "strict:platform-scopes",
      ok: Boolean(env.STEWARD_PLATFORM_KEY_SCOPES?.includes("platform:tenant:create")),
      detail: "platform key should include platform:tenant:create for steward tenant create",
    });
    checks.push({
      name: "strict:operator-recovery-scope",
      ok: hasConfiguredPlatformScope(env.STEWARD_PLATFORM_KEY_SCOPES, "platform:trade:operator"),
      detail:
        "at least one platform key must explicitly include platform:trade:operator, platform:*, or * before operator recovery is enabled",
    });
    checks.push({
      name: "strict:proxy-request-signing",
      ok: Boolean(env.STEWARD_PROXY_REQUEST_SIGNING_SECRETS),
      detail: "required for production proxy request signing",
    });
    // Governed provider dispatch needs the execution-auth secret for mint/claim
    // and the audit signing key for evidence export. Both are already in the required list; this
    // strict check states them as an explicit governed-route readiness gate so a
    // failed run is obvious, not a silent skip (U10). We VERIFY presence here;
    // we do NOT duplicate the secret-format checks.
    checks.push({
      name: "strict:governed-route-prerequisites",
      ok: Boolean(env.STEWARD_EXECUTION_AUTH_SECRET) && Boolean(env.STEWARD_AUDIT_SIGNING_KEY),
      detail:
        "governed provider dispatch requires STEWARD_EXECUTION_AUTH_SECRET for " +
        "mint/claim and STEWARD_AUDIT_SIGNING_KEY for /evidence. Missing either " +
        "fails closed at dispatch/evidence, never a silent pass.",
    });
  }

  if (options.institutional) {
    checks.push(...institutionalChecks(env));
    if (!options.strict) {
      return { ok: checks.every((check) => check.ok), checks };
    }
  }

  const api = options.api ?? new StewardApiClient({ baseUrl: env.STEWARD_API_URL });
  try {
    const health = await api.request("GET", "/health", undefined, { tenant: false });
    checks.push({ name: "api:/health", ok: true, detail: JSON.stringify(health) });
  } catch (error) {
    checks.push({ name: "api:/health", ok: !options.strict, detail: (error as Error).message });
  }
  let readyResponse: ReadyResponse | null = null;
  let readyError: unknown;
  try {
    const requestedAt = Date.now();
    const ready = await api.request<ReadyResponse>("GET", "/ready", undefined, { tenant: false });
    const receivedAt = Date.now();
    readyResponse = ready;
    const readyChecks = ready.checks ?? {};
    checks.push({ name: "api:/ready", ok: true, detail: JSON.stringify(ready) });
    appendReadyChecks(checks, readyChecks, options.strict === true, requestedAt, receivedAt);
  } catch (error) {
    readyError = error;
    readyResponse = readyResponseFromError(error);
    if (readyResponse) {
      const now = Date.now();
      checks.push({
        name: "api:/ready",
        ok: !options.strict,
        detail: JSON.stringify(readyResponse),
      });
      appendReadyChecks(checks, readyResponse.checks ?? {}, options.strict === true, now, now);
    }
  }
  if (!readyResponse) {
    const error = readyError;
    checks.push({
      name: "api:/ready",
      ok: !options.strict,
      detail: error instanceof Error ? error.message : "readiness response unavailable",
    });
    for (const name of [
      "ops:migration-tip",
      "ops:redis-reachability",
      "ops:proxy-clock-skew",
      "ops:api-database-clock-skew",
    ]) {
      checks.push({ name, ok: !options.strict, detail: "unavailable because /ready failed" });
    }
  }

  try {
    const integrity = await api.request<{
      valid?: unknown;
      chainValid?: unknown;
      checkpointPresent?: unknown;
      checkpointValid?: unknown;
      checkpointAtHead?: unknown;
      checkpointSeq?: unknown;
      chainHeadSeq?: unknown;
      governedRoutes?: ReadyCheck;
    }>("GET", "/audit/integrity");
    checks.push({
      name: "ops:governed-route-inventory",
      ok:
        integrity.governedRoutes?.ok === true ||
        (!options.strict && integrity.governedRoutes?.ok !== false),
      detail: operationalDetail(integrity.governedRoutes, "diagnostic unavailable"),
    });
    checks.push({
      name: "ops:audit-checkpoint-integrity",
      ok: integrity.valid === true || !options.strict,
      detail: JSON.stringify({
        chainValid: integrity.chainValid === true,
        checkpointPresent: integrity.checkpointPresent === true,
        checkpointValid: integrity.checkpointValid === true,
        checkpointAtHead: integrity.checkpointAtHead === true,
        checkpointSeq: integrity.checkpointSeq ?? null,
        chainHeadSeq: integrity.chainHeadSeq ?? null,
      }),
    });
  } catch (error) {
    checks.push({
      name: "ops:governed-route-inventory",
      ok: !options.strict,
      detail: (error as Error).message,
    });
    checks.push({
      name: "ops:audit-checkpoint-integrity",
      ok: !options.strict,
      detail: (error as Error).message,
    });
  }

  return { ok: checks.every((check) => check.ok), checks };
}

function appendReadyChecks(
  checks: DoctorCheck[],
  readyChecks: Record<string, ReadyCheck>,
  strict: boolean,
  requestedAt: number,
  receivedAt: number,
): void {
  for (const [name, source] of [
    ["ops:migration-tip", readyChecks.migrations],
    ["ops:redis-reachability", readyChecks.redis],
    ["ops:proxy-clock-skew", readyChecks.proxyClock],
  ] as const) {
    checks.push({
      name,
      ok: source?.ok === true || source?.required === false || (!strict && source?.ok !== false),
      detail: operationalDetail(source, "diagnostic unavailable"),
    });
  }
  const databaseDetail = readyChecks.database?.detail as
    | { clockSkewMs?: unknown; serverTime?: unknown }
    | undefined;
  const apiTime = Date.parse(String(databaseDetail?.serverTime ?? ""));
  const midpoint = requestedAt + (receivedAt - requestedAt) / 2;
  const apiSkewMs = Math.abs(apiTime - midpoint);
  const dbSkewMs = Number(databaseDetail?.clockSkewMs);
  const clocksOk =
    Number.isFinite(apiSkewMs) &&
    apiSkewMs <= 30_000 &&
    Number.isFinite(dbSkewMs) &&
    dbSkewMs <= 30_000;
  checks.push({
    name: "ops:api-database-clock-skew",
    ok: clocksOk || !strict,
    detail: JSON.stringify({ apiSkewMs: Math.round(apiSkewMs), databaseSkewMs: dbSkewMs }),
  });
}
