/**
 * Public origin configuration for this deployment.
 *
 * Single resolver for the settings that bind browser-facing behaviour to a
 * domain the operator controls:
 *
 *   - APP_URL                        public base URL (links, callbacks, SAML SP URLs, SIWE)
 *   - PASSKEY_ORIGIN                 default WebAuthn origin
 *   - PASSKEY_RP_ID                  default WebAuthn relying-party ID
 *   - EMAIL_FROM                     sender for Steward-delivered mail
 *   - EMAIL_AUTH_REDIRECT_BASE_URL   where GET /auth/callback/email sends the exchange code
 *
 * Trust rule: no hosted domain is ever used as a default. A deployment that
 * forgets one of these must not end up with passkeys bound to, links pointing
 * at, mail sent from, or login exchange codes redirected to a domain it does
 * not control.
 *
 *   - Production (NODE_ENV=production, or a Workers runtime that has not
 *     explicitly opted into development/test) fails closed: missing or invalid
 *     values throw. Entrypoints call assertPublicOriginConfig() at boot so the
 *     process refuses to start instead of failing per request.
 *   - Development, test, and embedded mode derive loopback defaults
 *     (http://localhost:<PORT>, login@localhost) so `bun run start:local`
 *     needs no extra configuration.
 *
 * Every value is read from the active runtime environment snapshot on each
 * call (see @stwd/shared/runtime-env), so Worker bindings stay request-local.
 */

import { runtimeEnvironmentValue } from "@stwd/shared/runtime-env";

export type EnvironmentReader = (name: string) => string | undefined;

export class PublicOriginConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PublicOriginConfigError";
  }
}

const DEFAULT_DEV_PORT = "3200";
const DEFAULT_DEV_EMAIL_FROM = "login@localhost";
const EMAIL_FROM_PATTERN = /^(?:[^<>\r\n]*<[^<>\s@]+@[^<>\s@]+>|[^<>\s@]+@[^<>\s@]+)$/;
const RP_ID_PATTERN = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$/;

function read(env: EnvironmentReader, name: string): string | undefined {
  const value = env(name)?.trim();
  return value ? value : undefined;
}

/**
 * Whether public origin settings must be explicit. Mirrors the repo's existing
 * production posture: NODE_ENV=production, or a Workers runtime (which treats
 * an omitted NODE_ENV as production) unless NODE_ENV is development or test.
 */
export function isProductionPublicOriginRuntime(
  env: EnvironmentReader = runtimeEnvironmentValue,
): boolean {
  const nodeEnvironment = read(env, "NODE_ENV");
  if (nodeEnvironment === "production") return true;
  return (
    read(env, "STEWARD_RUNTIME") === "workers" &&
    nodeEnvironment !== "development" &&
    nodeEnvironment !== "test"
  );
}

function isLoopbackHostname(hostname: string): boolean {
  return (
    hostname === "localhost" ||
    hostname === "127.0.0.1" ||
    hostname === "[::1]" ||
    hostname.endsWith(".localhost")
  );
}

function devPort(env: EnvironmentReader): string {
  const port = read(env, "PORT");
  return port && /^[1-9][0-9]{0,4}$/.test(port) ? port : DEFAULT_DEV_PORT;
}

function devAppUrl(env: EnvironmentReader): string {
  return `http://localhost:${devPort(env)}`;
}

/**
 * Parse an operator-supplied URL. Production requires https; plain http is
 * accepted there only for loopback hosts (local trial stacks), which can never
 * be reached by a third party.
 */
function parsePublicUrl(name: string, value: string, production: boolean): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new PublicOriginConfigError(`${name} must be an absolute http(s) URL`);
  }
  if (url.username || url.password) {
    throw new PublicOriginConfigError(`${name} must not embed credentials`);
  }
  if (url.search || url.hash) {
    throw new PublicOriginConfigError(`${name} must not contain a query or fragment`);
  }
  if (url.protocol === "https:") return url;
  if (url.protocol === "http:" && (!production || isLoopbackHostname(url.hostname))) return url;
  throw new PublicOriginConfigError(
    production
      ? `${name} must be an https URL in production (plain http is accepted only for loopback hosts)`
      : `${name} must use http or https`,
  );
}

function parseBareOrigin(name: string, value: string, production: boolean): string {
  const url = parsePublicUrl(name, value, production);
  if (url.origin !== value.replace(/\/$/, "")) {
    throw new PublicOriginConfigError(
      `${name} must be a bare origin (scheme://host[:port]) with no path`,
    );
  }
  return url.origin;
}

/**
 * Public base URL of this deployment, without a trailing slash. May carry a
 * path prefix (for example https://example.com/steward).
 */
export function resolveAppUrl(env: EnvironmentReader = runtimeEnvironmentValue): string {
  const production = isProductionPublicOriginRuntime(env);
  const raw = read(env, "APP_URL");
  if (!raw) {
    if (production) {
      throw new PublicOriginConfigError(
        "APP_URL is required in production: set it to this deployment's public https base URL",
      );
    }
    return devAppUrl(env);
  }
  const url = parsePublicUrl("APP_URL", raw, production);
  return `${url.origin}${url.pathname}`.replace(/\/+$/, "");
}

/** Origin (scheme://host[:port]) of resolveAppUrl(). */
export function resolveAppOrigin(env: EnvironmentReader = runtimeEnvironmentValue): string {
  return new URL(resolveAppUrl(env)).origin;
}

/**
 * Operator-configured APP_URL, validated, or undefined when unset. For call
 * sites that keep their own development fallback (OAuth callback URLs derive
 * from the request in development). Production callers must use
 * resolveAppUrl() instead.
 */
export function readConfiguredAppUrl(
  env: EnvironmentReader = runtimeEnvironmentValue,
): string | undefined {
  return read(env, "APP_URL") ? resolveAppUrl(env) : undefined;
}

function validateRpId(rpId: string, originHostname: string): string {
  const normalized = rpId.toLowerCase();
  if (!RP_ID_PATTERN.test(normalized)) {
    throw new PublicOriginConfigError(
      "PASSKEY_RP_ID must be a bare domain (no scheme, port, path, or wildcard)",
    );
  }
  if (!normalized.includes(".") && normalized !== "localhost") {
    throw new PublicOriginConfigError(
      "PASSKEY_RP_ID must be a registrable domain, not a bare top-level label",
    );
  }
  const host = originHostname.toLowerCase();
  if (host !== normalized && !host.endsWith(`.${normalized}`)) {
    throw new PublicOriginConfigError(
      "PASSKEY_RP_ID must equal the PASSKEY_ORIGIN host or a parent domain of it",
    );
  }
  return normalized;
}

/**
 * Default WebAuthn relying party for requests without a recognised Origin.
 * Development derives both values from APP_URL (or http://localhost:<PORT>).
 */
export function resolvePasskeyDefaults(env: EnvironmentReader = runtimeEnvironmentValue): {
  rpId: string;
  origin: string;
} {
  const production = isProductionPublicOriginRuntime(env);
  const rawOrigin = read(env, "PASSKEY_ORIGIN");
  const rawRpId = read(env, "PASSKEY_RP_ID");
  if (production) {
    const missing = [!rawOrigin && "PASSKEY_ORIGIN", !rawRpId && "PASSKEY_RP_ID"].filter(Boolean);
    if (missing.length > 0) {
      throw new PublicOriginConfigError(
        `${missing.join(" and ")} ${missing.length > 1 ? "are" : "is"} required in production: set them to the domain your users register passkeys on`,
      );
    }
  }
  const origin = rawOrigin
    ? parseBareOrigin("PASSKEY_ORIGIN", rawOrigin, production)
    : resolveAppOrigin(env);
  const hostname = new URL(origin).hostname;
  const rpId = rawRpId ? validateRpId(rawRpId, hostname) : hostname;
  return { rpId, origin };
}

/** Operator-configured EMAIL_FROM, validated, or undefined when unset. */
export function readConfiguredEmailFrom(
  env: EnvironmentReader = runtimeEnvironmentValue,
): string | undefined {
  const raw = read(env, "EMAIL_FROM");
  if (!raw) return undefined;
  if (raw.length > 320 || !EMAIL_FROM_PATTERN.test(raw)) {
    throw new PublicOriginConfigError(
      'EMAIL_FROM must be a single address ("login@example.com" or "Name <login@example.com>")',
    );
  }
  return raw;
}

/**
 * Sender address for Steward-delivered mail. Production requires EMAIL_FROM;
 * development defaults to login@localhost.
 */
export function resolveEmailFrom(env: EnvironmentReader = runtimeEnvironmentValue): string {
  const configured = readConfiguredEmailFrom(env);
  if (configured) return configured;
  if (isProductionPublicOriginRuntime(env)) {
    throw new PublicOriginConfigError(
      "EMAIL_FROM is required in production when Steward delivers email: set it to a sender on a domain you control",
    );
  }
  return DEFAULT_DEV_EMAIL_FROM;
}

/**
 * Origin that GET /auth/callback/email redirects to (as <origin>/login with
 * the one-time exchange code in the URL fragment). Defaults to the
 * deployment's own APP_URL origin, so the exchange code never leaves the
 * configured origin unless the operator explicitly names another one.
 */
export function resolveEmailAuthRedirectBaseUrl(
  env: EnvironmentReader = runtimeEnvironmentValue,
): string {
  const raw = read(env, "EMAIL_AUTH_REDIRECT_BASE_URL");
  if (!raw) return resolveAppOrigin(env);
  return parseBareOrigin("EMAIL_AUTH_REDIRECT_BASE_URL", raw, isProductionPublicOriginRuntime(env));
}

/**
 * Collect every public origin problem for the active environment. Empty in a
 * valid configuration. Development only reports explicitly set but invalid
 * values; production also reports missing ones.
 */
export function publicOriginConfigProblems(
  env: EnvironmentReader = runtimeEnvironmentValue,
): string[] {
  const problems = new Set<string>();
  const check = (resolve: () => unknown) => {
    try {
      resolve();
    } catch (error) {
      if (!(error instanceof PublicOriginConfigError)) throw error;
      problems.add(error.message);
    }
  };
  check(() => resolveAppUrl(env));
  check(() => resolvePasskeyDefaults(env));
  check(() => resolveEmailAuthRedirectBaseUrl(env));
  check(() => {
    if (isProductionPublicOriginRuntime(env) && read(env, "RESEND_API_KEY")) {
      resolveEmailFrom(env);
    } else {
      readConfiguredEmailFrom(env);
    }
  });
  return [...problems];
}

/** Boot-time gate: throw when the public origin configuration is unusable. */
export function assertPublicOriginConfig(env: EnvironmentReader = runtimeEnvironmentValue): void {
  const problems = publicOriginConfigProblems(env);
  if (problems.length > 0) {
    throw new PublicOriginConfigError(
      `Refusing to start: invalid public origin configuration: ${problems.join("; ")}`,
    );
  }
}
