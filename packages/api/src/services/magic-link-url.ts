/**
 * Validation helpers for tenant-configured magic-link routing.
 *
 * A magic link carries a login credential (the token) in its query string.
 * EmailAuth builds it as `new URL(callbackPath, baseUrl)`, so both inputs must
 * be constrained tightly enough that the resulting link can never leave the
 * tenant's configured origin.
 */

/**
 * Probe origin used to prove a callback path cannot escape its base origin.
 * `.invalid` is reserved (RFC 2606) and never resolves.
 */
export const MAGIC_LINK_PROBE_ORIGIN = "https://steward-probe.invalid";

// C0 controls, DEL, and whitespace. WHATWG URL parsing silently strips tabs and
// newlines and trims leading/trailing C0/space, so a value containing them does
// not mean what it looks like.
const UNSAFE_PATH_CHARS = /[\u0000-\u0020\u007f]/;

/**
 * `magicLinkCallbackPath` must be an absolute, same-origin path.
 *
 * Rather than pattern-matching every protocol-relative or backslash variant
 * (`//evil.example`, `/\evil.example`, `\\evil.example`, ...), the path is
 * resolved against a probe origin and the origin must survive unchanged.
 * Backslashes and control/whitespace characters are rejected outright because
 * browsers and URL parsers normalise them in surprising ways.
 */
export function isSafeMagicLinkCallbackPath(value: string): boolean {
  if (!value.startsWith("/") || value.startsWith("//")) return false;
  if (value.includes("\\")) return false;
  if (UNSAFE_PATH_CHARS.test(value)) return false;
  let resolved: URL;
  try {
    resolved = new URL(value, MAGIC_LINK_PROBE_ORIGIN);
  } catch {
    return false;
  }
  return resolved.origin === MAGIC_LINK_PROBE_ORIGIN;
}

/**
 * `magicLinkBaseUrl` must be a bare HTTP(S) origin: no embedded credentials,
 * no query, no fragment, and no path beyond a single trailing slash (which
 * EmailAuth strips). The callback path owns the path portion. The accepted
 * schemes match the global `EMAIL_MAGIC_LINK_BASE_URL` contract.
 */
export function isSafeMagicLinkBaseUrl(value: string): boolean {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return false;
  if (url.username || url.password || url.search || url.hash) return false;
  // `new URL` drops an empty `?`/`#`, so also check the raw input.
  if (value.includes("?") || value.includes("#") || value.includes("@")) return false;
  return url.pathname === "/";
}

/**
 * Parse a request `Origin` header as a candidate magic-link origin. Returns the
 * origin only when it is an https bare origin in canonical form (the parsed
 * `origin` round-trips byte-for-byte), so paths, queries, fragments, userinfo,
 * default ports, mixed case, and trailing slashes are all rejected.
 */
export function canonicalHttpsRequestOrigin(rawOrigin: string | undefined | null): string | null {
  if (!rawOrigin) return null;
  let parsed: URL;
  try {
    parsed = new URL(rawOrigin);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:") return null;
  if (parsed.username || parsed.password) return null;
  if (parsed.origin !== rawOrigin) return null;
  return parsed.origin;
}
