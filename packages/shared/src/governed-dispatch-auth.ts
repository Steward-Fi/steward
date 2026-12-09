/**
 * governed-dispatch-auth.ts — HMAC-SHA256 authentication for the private
 * API -> proxy governed-execution dispatch hop.
 *
 * The signed message is `${timestamp}.${rawBody}`. The signature header carries
 * `sha256=<lowercase hex>`. Verification is constant time over equal-length
 * buffers and enforces a bounded clock skew so captured requests cannot be
 * replayed indefinitely (the dispatch itself is additionally single-claim).
 */

import { createHmac, timingSafeEqual } from "node:crypto";

export const GOVERNED_DISPATCH_TIMESTAMP_HEADER = "x-steward-dispatch-timestamp";
export const GOVERNED_DISPATCH_SIGNATURE_HEADER = "x-steward-dispatch-signature";
export const GOVERNED_DISPATCH_PATH = "/internal/governed-executions/dispatch";
export const MIN_GOVERNED_DISPATCH_SECRET_LENGTH = 32;
export const MAX_GOVERNED_DISPATCH_SKEW_SECONDS = 60;

const SIGNATURE_RE = /^sha256=[0-9a-f]{64}$/;
const TIMESTAMP_RE = /^[0-9]{1,15}$/;

export type GovernedDispatchVerifyResult =
  | { ok: true }
  | {
      ok: false;
      code: "DISPATCH_AUTH_NOT_CONFIGURED" | "DISPATCH_AUTH_INVALID";
      httpStatus: 503 | 401;
    };

export function isGovernedDispatchSecretUsable(secret: string | undefined): secret is string {
  return typeof secret === "string" && secret.length >= MIN_GOVERNED_DISPATCH_SECRET_LENGTH;
}

function computeSignature(secret: string, timestamp: string, rawBody: string): string {
  return `sha256=${createHmac("sha256", secret).update(`${timestamp}.${rawBody}`, "utf8").digest("hex")}`;
}

export function signGovernedDispatchRequest(
  secret: string,
  rawBody: string,
  timestampSeconds: number = Math.floor(Date.now() / 1000),
): { timestamp: string; signature: string } {
  if (!isGovernedDispatchSecretUsable(secret)) {
    throw new Error("governed dispatch secret is too short");
  }
  if (!Number.isSafeInteger(timestampSeconds) || timestampSeconds < 0) {
    throw new Error("governed dispatch timestamp is invalid");
  }
  const timestamp = String(timestampSeconds);
  return { timestamp, signature: computeSignature(secret, timestamp, rawBody) };
}

export function verifyGovernedDispatchRequest(input: {
  secret: string | undefined;
  timestampHeader: string | undefined;
  signatureHeader: string | undefined;
  rawBody: string;
  nowSeconds?: number;
}): GovernedDispatchVerifyResult {
  if (!isGovernedDispatchSecretUsable(input.secret)) {
    return { ok: false, code: "DISPATCH_AUTH_NOT_CONFIGURED", httpStatus: 503 };
  }
  const invalid = { ok: false, code: "DISPATCH_AUTH_INVALID", httpStatus: 401 } as const;
  const { timestampHeader, signatureHeader } = input;
  if (typeof timestampHeader !== "string" || !TIMESTAMP_RE.test(timestampHeader)) return invalid;
  if (typeof signatureHeader !== "string" || !SIGNATURE_RE.test(signatureHeader)) return invalid;
  const ts = Number(timestampHeader);
  const now = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(ts) || Math.abs(now - ts) > MAX_GOVERNED_DISPATCH_SKEW_SECONDS) {
    return invalid;
  }
  const expected = Buffer.from(
    computeSignature(input.secret, timestampHeader, input.rawBody),
    "utf8",
  );
  const provided = Buffer.from(signatureHeader, "utf8");
  if (expected.length !== provided.length) return invalid;
  return timingSafeEqual(expected, provided) ? { ok: true } : invalid;
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

/**
 * Validate the configured proxy dispatch base URL. Returns the normalized
 * origin + base path without a trailing slash. Throws on anything else.
 */
export function validateGovernedDispatchUrl(rawUrl: string): string {
  if (typeof rawUrl !== "string" || rawUrl.length === 0 || rawUrl.trim() !== rawUrl) {
    throw new Error("governed dispatch URL is invalid");
  }
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new Error("governed dispatch URL is invalid");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("governed dispatch URL must use http or https");
  }
  if (
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    rawUrl.includes("?") ||
    rawUrl.includes("#")
  ) {
    throw new Error("governed dispatch URL must not carry credentials, query, or fragment");
  }
  if (url.protocol !== "https:" && !LOOPBACK_HOSTS.has(url.hostname)) {
    throw new Error("governed dispatch URL must use https unless loopback");
  }
  const path = url.pathname.replace(/\/+$/, "");
  return `${url.origin}${path}`;
}
