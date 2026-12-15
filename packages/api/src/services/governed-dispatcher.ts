/**
 * governed-dispatcher.ts — private API -> proxy governed dispatch client.
 *
 * Configuration (both or neither):
 *   STEWARD_PROXY_DISPATCH_URL     proxy base URL (https, or http on loopback)
 *   STEWARD_PROXY_DISPATCH_SECRET  shared HMAC secret (>= 32 chars)
 *
 * Neither set  -> not configured; execute stays `execution_ready`-only.
 * One set / invalid -> fail closed (GOVERNED_DISPATCHER_MISCONFIGURED, 503).
 *
 * The proxy returns only a zero-readback summary. This client re-projects it
 * through an allow-list so no other field can reach the API response.
 */

import {
  GOVERNED_DISPATCH_PATH,
  GOVERNED_DISPATCH_SIGNATURE_HEADER,
  GOVERNED_DISPATCH_TIMESTAMP_HEADER,
  isGovernedDispatchSecretUsable,
  signGovernedDispatchRequest,
  validateGovernedDispatchUrl,
} from "@stwd/shared";

export const DEFAULT_GOVERNED_DISPATCH_TIMEOUT_MS = 15_000;
const MAX_DISPATCH_RESPONSE_BYTES = 16 * 1024;

export type GovernedDispatcherConfig =
  | { configured: false }
  | { configured: true; ok: true; baseUrl: string; secret: string }
  | { configured: true; ok: false; code: "GOVERNED_DISPATCHER_MISCONFIGURED"; httpStatus: 503 };

export interface GovernedDispatchSummary {
  ok: boolean;
  code: string;
  httpStatus: number;
  dispatchState?: string;
  executionId?: string;
  upstreamStatusCode?: number;
}

export type GovernedDispatchTriggerResult =
  | { configured: false }
  | (GovernedDispatchSummary & { configured: true });

function envValue(name: string): string | undefined {
  const v = process.env[name];
  return typeof v === "string" && v.length > 0 ? v : undefined;
}

export function readGovernedDispatcherConfig(): GovernedDispatcherConfig {
  const rawUrl = envValue("STEWARD_PROXY_DISPATCH_URL");
  const secret = envValue("STEWARD_PROXY_DISPATCH_SECRET");
  if (rawUrl === undefined && secret === undefined) return { configured: false };
  const misconfigured = {
    configured: true,
    ok: false,
    code: "GOVERNED_DISPATCHER_MISCONFIGURED",
    httpStatus: 503,
  } as const;
  if (rawUrl === undefined || secret === undefined) return misconfigured;
  if (!isGovernedDispatchSecretUsable(secret)) return misconfigured;
  let baseUrl: string;
  try {
    baseUrl = validateGovernedDispatchUrl(rawUrl);
  } catch {
    return misconfigured;
  }
  return { configured: true, ok: true, baseUrl, secret };
}

function transportFailed(): GovernedDispatchSummary {
  return { ok: false, code: "EXEC_DISPATCH_TRANSPORT_FAILED", httpStatus: 502 };
}

async function readBoundedText(res: Response): Promise<string | null> {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_DISPATCH_RESPONSE_BYTES) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

const CODE_RE = /^[A-Z][A-Z0-9_]{0,63}$/;
const STATE_RE = /^[a-z_]{1,32}$/;

function projectSummary(status: number, raw: unknown): GovernedDispatchSummary {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return transportFailed();
  const r = raw as Record<string, unknown>;
  if (typeof r.ok !== "boolean" || typeof r.code !== "string" || !CODE_RE.test(r.code)) {
    return transportFailed();
  }
  const ok = r.ok && status === 200;
  return {
    ok,
    code: r.code,
    httpStatus: ok ? 200 : status >= 200 && status < 600 && status !== 200 ? status : 502,
    ...(typeof r.dispatchState === "string" && STATE_RE.test(r.dispatchState)
      ? { dispatchState: r.dispatchState }
      : {}),
    ...(typeof r.executionId === "string" && r.executionId.length <= 128
      ? { executionId: r.executionId }
      : {}),
    ...(typeof r.upstreamStatusCode === "number" && Number.isInteger(r.upstreamStatusCode)
      ? { upstreamStatusCode: r.upstreamStatusCode }
      : {}),
  };
}

export async function triggerGovernedDispatch(
  intentId: string,
  tenantId: string,
  options: { timeoutMs?: number; config?: GovernedDispatcherConfig } = {},
): Promise<GovernedDispatchTriggerResult> {
  const config = options.config ?? readGovernedDispatcherConfig();
  if (!config.configured) return { configured: false };
  if (!config.ok) {
    return { configured: true, ok: false, code: config.code, httpStatus: config.httpStatus };
  }
  const rawBody = JSON.stringify({ intentId, tenantId });
  const { timestamp, signature } = signGovernedDispatchRequest(config.secret, rawBody);
  const timeoutMs = options.timeoutMs ?? DEFAULT_GOVERNED_DISPATCH_TIMEOUT_MS;

  let res: Response;
  try {
    res = await fetch(`${config.baseUrl}${GOVERNED_DISPATCH_PATH}`, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        "content-type": "application/json",
        [GOVERNED_DISPATCH_TIMESTAMP_HEADER]: timestamp,
        [GOVERNED_DISPATCH_SIGNATURE_HEADER]: signature,
      },
      body: rawBody,
    });
  } catch {
    return { configured: true, ...transportFailed() };
  }

  let text: string | null;
  try {
    text = await readBoundedText(res);
  } catch {
    return { configured: true, ...transportFailed() };
  }
  if (text === null) return { configured: true, ...transportFailed() };
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { configured: true, ...transportFailed() };
  }
  return { configured: true, ...projectSummary(res.status, parsed) };
}
