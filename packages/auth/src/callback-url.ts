/**
 * Canonical validation for links Steward puts in outbound auth email
 * (magic-link callbacks, tenant invitations).
 *
 * A link is built as `new URL(path, origin)`. WHATWG URL resolution treats a
 * leading `//`, a backslash, or dot segments as authority or path rewrites, so
 * a path that "starts with /" can still move the link to another host. Every
 * writer and every sender therefore goes through the same two checks:
 *
 * - the base is an exact origin: `https://host[:port]` with nothing after it
 *   but an optional trailing slash, no credentials, query or fragment.
 *   `http:` is accepted only for loopback hosts outside production.
 * - the path is canonical: starts with a single `/`, has no backslash, no
 *   percent-encoded `/`, `\` or `.`, no `.`/`..` segments, no query or
 *   fragment, no whitespace or control characters, and survives URL
 *   resolution unchanged on the same origin.
 */

export class EmailCallbackUrlError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EmailCallbackUrlError";
  }
}

export type EmailCallbackOriginOptions = {
  /**
   * Permit `http:` origins. Only for operator-supplied environment config
   * (APP_URL / EMAIL_MAGIC_LINK_BASE_URL); tenant-supplied config is always
   * held to https.
   */
  allowHttp?: boolean;
};

/** Return the canonical origin for `value`, or throw EmailCallbackUrlError. */
export function canonicalEmailCallbackOrigin(
  value: string,
  options: EmailCallbackOriginOptions = {},
): string {
  if (typeof value !== "string" || value.trim() !== value || value.length === 0) {
    throw new EmailCallbackUrlError("callback base must be a non-empty URL without whitespace");
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new EmailCallbackUrlError("callback base must be an absolute URL");
  }
  const httpAllowed = url.protocol === "http:" && options.allowHttp === true;
  if (url.protocol !== "https:" && !httpAllowed) {
    throw new EmailCallbackUrlError("callback base must use https");
  }
  if (url.username || url.password) {
    throw new EmailCallbackUrlError("callback base must not contain credentials");
  }
  if (url.search || url.hash || value.includes("?") || value.includes("#")) {
    throw new EmailCallbackUrlError("callback base must not contain a query or fragment");
  }
  if (value !== url.origin && value !== `${url.origin}/`) {
    throw new EmailCallbackUrlError("callback base must be an origin with no path");
  }
  return url.origin;
}

/** Throw EmailCallbackUrlError unless `path` is a canonical root-relative path. */
export function assertCanonicalEmailCallbackPath(path: string): void {
  if (typeof path !== "string" || path.length === 0 || path.length > 512) {
    throw new EmailCallbackUrlError("callback path must be a non-empty string");
  }
  if (!path.startsWith("/") || path.startsWith("//")) {
    throw new EmailCallbackUrlError("callback path must be a root-relative path");
  }
  if (path.includes("\\")) {
    throw new EmailCallbackUrlError("callback path must not contain a backslash");
  }
  // Only unreserved, sub-delim, ':' '@' and '/' characters plus %XX escapes.
  if (!/^[A-Za-z0-9\-._~!$&'()*+,;=:@/%]+$/.test(path)) {
    throw new EmailCallbackUrlError("callback path contains a disallowed character");
  }
  if (/%(?![0-9A-Fa-f]{2})/.test(path)) {
    throw new EmailCallbackUrlError("callback path contains a malformed escape");
  }
  if (/%(2f|5c|2e|00)/i.test(path)) {
    throw new EmailCallbackUrlError("callback path must not encode '/', '\\', '.' or NUL");
  }
  if (path.split("/").some((segment) => segment === "." || segment === "..")) {
    throw new EmailCallbackUrlError("callback path must not contain dot segments");
  }
}

/**
 * Resolve `path` against `base` and return the URL only if it is still on the
 * same canonical origin with the path unchanged.
 */
export function resolveEmailCallbackUrl(
  base: string,
  path: string,
  options: EmailCallbackOriginOptions = {},
): URL {
  const origin = canonicalEmailCallbackOrigin(base, options);
  assertCanonicalEmailCallbackPath(path);
  const url = new URL(path, origin);
  if (url.origin !== origin || url.pathname !== path || url.search || url.hash) {
    throw new EmailCallbackUrlError("callback URL must stay on the configured origin");
  }
  return url;
}

/** Non-throwing variant for request validation. Returns an error message or null. */
export function emailCallbackConfigError(
  base: string | undefined,
  path: string | undefined,
  options: EmailCallbackOriginOptions = {},
): string | null {
  try {
    if (base !== undefined) canonicalEmailCallbackOrigin(base, options);
    if (path !== undefined) assertCanonicalEmailCallbackPath(path);
    if (base !== undefined && path !== undefined) resolveEmailCallbackUrl(base, path, options);
    return null;
  } catch (error) {
    if (error instanceof EmailCallbackUrlError) return error.message;
    throw error;
  }
}
