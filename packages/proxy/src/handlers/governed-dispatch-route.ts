/**
 * governed-dispatch-route.ts — private API -> proxy governed dispatch endpoint.
 *
 *   POST /internal/governed-executions/dispatch
 *
 * Mounted BEFORE the agent auth middleware: agent JWTs never reach it. The only
 * accepted credential is an HMAC-SHA256 signature over `${timestamp}.${body}`
 * keyed by STEWARD_PROXY_DISPATCH_SECRET. The response is the zero-readback
 * dispatch summary only: never the upstream body, upstream headers, or any
 * credential material.
 */

import {
  decodeUtf8Strict,
  GOVERNED_DISPATCH_SIGNATURE_HEADER,
  GOVERNED_DISPATCH_TIMESTAMP_HEADER,
  isGovernedDispatchSecretUsable,
  strictParseJson,
  verifyGovernedDispatchRequest,
} from "@stwd/shared";
import type { Context } from "hono";
import { dispatchGovernedExecution, type GovernedDispatchResult } from "./governed-execution";

export const MAX_GOVERNED_DISPATCH_BODY_BYTES = 16 * 1024;
const MAX_ID_LENGTH = 256;

type Dispatcher = (intentId: string, tenantId: string) => Promise<GovernedDispatchResult>;
let dispatcher: Dispatcher = dispatchGovernedExecution;

/** Test-only seam (production never reassigns it). */
export function __setGovernedDispatcherForTests(fn: Dispatcher | null): void {
  dispatcher = fn ?? dispatchGovernedExecution;
}

function fail(c: Context, code: string, status: 400 | 401 | 413 | 500 | 503) {
  return c.json({ ok: false, code }, status);
}

/** Read at most `limit` bytes; returns null when the body is larger. */
async function readBounded(req: Request, limit: number): Promise<Uint8Array | null> {
  const declared = req.headers.get("content-length");
  if (declared !== null) {
    const n = Number(declared);
    if (!Number.isFinite(n) || n < 0 || n > limit) return null;
  }
  if (!req.body) return new Uint8Array(0);
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const chunk of chunks) {
    out.set(chunk, off);
    off += chunk.byteLength;
  }
  return out;
}

function isId(v: unknown): v is string {
  return typeof v === "string" && v.length > 0 && v.length <= MAX_ID_LENGTH;
}

export async function handleGovernedDispatch(c: Context) {
  c.header("Cache-Control", "no-store");

  const bytes = await readBounded(c.req.raw, MAX_GOVERNED_DISPATCH_BODY_BYTES);
  if (bytes === null) return fail(c, "DISPATCH_REQUEST_TOO_LARGE", 413);

  let rawBody: string;
  try {
    rawBody = decodeUtf8Strict(bytes);
  } catch {
    // An undecodable body can never carry a valid signature (the signer signs
    // UTF-8 text). Report auth state, not a parse error, so this is no oracle.
    if (!isGovernedDispatchSecretUsable(process.env.STEWARD_PROXY_DISPATCH_SECRET)) {
      return fail(c, "DISPATCH_AUTH_NOT_CONFIGURED", 503);
    }
    return fail(c, "DISPATCH_AUTH_INVALID", 401);
  }

  const auth = verifyGovernedDispatchRequest({
    secret: process.env.STEWARD_PROXY_DISPATCH_SECRET,
    timestampHeader: c.req.header(GOVERNED_DISPATCH_TIMESTAMP_HEADER),
    signatureHeader: c.req.header(GOVERNED_DISPATCH_SIGNATURE_HEADER),
    rawBody,
  });
  if (!auth.ok) return fail(c, auth.code, auth.httpStatus);

  let parsed: unknown;
  try {
    parsed = strictParseJson(rawBody);
  } catch {
    return fail(c, "DISPATCH_REQUEST_INVALID", 400);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return fail(c, "DISPATCH_REQUEST_INVALID", 400);
  }
  const record = parsed as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  if (keys.length !== 2 || keys[0] !== "intentId" || keys[1] !== "tenantId") {
    return fail(c, "DISPATCH_REQUEST_INVALID", 400);
  }
  const { intentId, tenantId } = record;
  if (!isId(intentId) || !isId(tenantId)) return fail(c, "DISPATCH_REQUEST_INVALID", 400);

  let result: GovernedDispatchResult;
  try {
    result = await dispatcher(intentId, tenantId);
  } catch {
    return fail(c, "DISPATCH_INTERNAL_ERROR", 500);
  }

  // Explicit allow-list projection: nothing else from the dispatcher (or the
  // upstream) can ride along.
  const summary = {
    ok: result.ok === true,
    code: result.code,
    intentId: result.intentId,
    ...(typeof result.executionId === "string" ? { executionId: result.executionId } : {}),
    ...(typeof result.dispatchState === "string" ? { dispatchState: result.dispatchState } : {}),
    ...(typeof result.upstreamStatusCode === "number"
      ? { upstreamStatusCode: result.upstreamStatusCode }
      : {}),
  };
  const status = summary.ok ? 200 : result.httpStatus;
  return c.json(summary, status as never);
}
