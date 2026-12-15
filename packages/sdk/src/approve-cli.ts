/**
 * approve-cli.ts: attended officer review for ONE pending vault transaction.
 *
 * Commands:
 *   show    <agentId> <txId>   fetch and print the full review of a pending transaction
 *   approve <agentId> <txId>   review, confirm, then POST /vault/:agentId/approve/:txId
 *   reject  <agentId> <txId>   review, confirm, then POST /vault/:agentId/reject/:txId
 *
 * Safety properties:
 *   - Nothing is approved or rejected blind. The operator either confirms
 *     interactively ("y"/"yes" only; anything else, including EOF, aborts) or
 *     passes `--confirm-digest <digest>` that must equal the review digest of
 *     the transaction exactly as it is pending right now.
 *   - The review digest is the server-provided `reviewDigest` when present,
 *     otherwise a SHA-256 over the canonical JSON of the reviewed fields
 *     (agent, tx id, chain, target, value, calldata, action type, payload).
 *   - The transaction is re-fetched immediately before the decision POST. If
 *     its digest changed, or it left the approval queue, the CLI refuses and
 *     sends no decision request.
 *   - The bearer token is read from STEWARD_TOKEN or `--token-file`, never from
 *     argv, and is never written to stdout/stderr (server messages are
 *     sanitized and redacted before display).
 *   - The API URL must be https, except loopback hosts for local development.
 *     URLs with embedded credentials are refused. Redirects are refused.
 *   - Every non-2xx response fails closed with a distinct exit code.
 *
 * All IO is injected so the logic is testable without a terminal.
 */
import { createHash } from "node:crypto";

export const EXIT = {
  OK: 0,
  /** Network failure, 5xx, or an unexpected response. */
  FAIL: 1,
  /** Bad arguments or configuration (URL, missing token, ...). */
  USAGE: 2,
  /** 401 / 403: not authenticated, not authorized, MFA, separation of duties. */
  AUTH: 3,
  /** 404: agent or transaction not found. */
  NOT_FOUND: 4,
  /** 409, or the transaction is no longer pending. */
  CONFLICT: 5,
  /** Operator declined, EOF at the prompt, or the review digest did not match. */
  ABORTED: 6,
} as const;

export type ExitCode = (typeof EXIT)[keyof typeof EXIT];

export interface ApproveCliIo {
  out(line: string): void;
  err(line: string): void;
  /** Read one line of operator input. Resolves `null` on EOF. */
  readLine(prompt: string): Promise<string | null>;
  readFile(path: string): Promise<string>;
  fetch: typeof fetch;
}

export interface ApproveCliEnv {
  STEWARD_API_URL?: string;
  STEWARD_TENANT_ID?: string;
  STEWARD_TOKEN?: string;
}

export interface ReviewItem {
  agentId: string;
  txId: string;
  status: string;
  chainId: number | string | null;
  to: string | null;
  value: string | null;
  data: string | null;
  actionType: string | null;
  actionPayload: unknown;
  policyResults: Array<{ type?: string; passed?: boolean; reason?: string }>;
  createdAt: string | null;
  queueId: string | null;
  requestedAt: string | null;
  requestedBy: string | null;
  serverDigest: string | null;
  reviewDigest: string;
}

const USAGE = [
  "usage: steward-approve <show|approve|reject> <agentId> <txId> [options]",
  "",
  "options:",
  "  --api-url URL            Steward API base URL (or STEWARD_API_URL); https required except loopback",
  "  --tenant-id ID           tenant id (or STEWARD_TENANT_ID)",
  "  --token-file PATH        file holding the owner/admin session token (or STEWARD_TOKEN)",
  "  --confirm-digest DIGEST  non-interactive confirmation; must equal the displayed review digest",
  "  --comment TEXT           approval comment (approve)",
  "  --reason TEXT            rejection reason (reject)",
  "",
  "exit codes: 0 ok, 1 failure, 2 usage, 3 auth (401/403), 4 not found, 5 conflict, 6 aborted/digest mismatch",
].join("\n");

const VALUE_FLAGS = new Set([
  "api-url",
  "tenant-id",
  "token-file",
  "confirm-digest",
  "comment",
  "reason",
]);

const REQUEST_TIMEOUT_MS = 15_000;
const MAX_FIELD_CHARS = 2_000;
const MAX_PENDING_PAGES = 20;
const PENDING_PAGE_SIZE = 100;

type ParsedArgs = {
  positional: string[];
  flags: Record<string, string>;
  help: boolean;
};

export function parseApproveArgs(argv: string[]): ParsedArgs | string {
  const positional: string[] = [];
  const flags: Record<string, string> = {};
  let help = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--help" || arg === "-h") {
      help = true;
      continue;
    }
    if (!arg.startsWith("--")) {
      positional.push(arg);
      continue;
    }
    const eq = arg.indexOf("=");
    const name = eq === -1 ? arg.slice(2) : arg.slice(2, eq);
    if (name === "token" || name === "api-key") {
      return `--${name} is not accepted on the command line; use STEWARD_TOKEN or --token-file`;
    }
    if (!VALUE_FLAGS.has(name)) return `unknown option --${name}`;
    let value: string | undefined;
    if (eq !== -1) value = arg.slice(eq + 1);
    else {
      value = argv[i + 1];
      i++;
    }
    if (value === undefined || value === "") return `--${name} requires a value`;
    flags[name] = value;
  }
  return { positional, flags, help };
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

export function isLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase();
  if (LOOPBACK_HOSTS.has(host) || host.endsWith(".localhost")) return true;
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
}

/** Validate the API base URL. Returns the normalized base (no trailing slash) or an error. */
export function validateApiUrl(raw: string | undefined): { url: string } | { error: string } {
  if (!raw || raw.trim() === "") {
    return { error: "API URL is required (--api-url or STEWARD_API_URL)" };
  }
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    return { error: "API URL is not a valid URL" };
  }
  if (parsed.username || parsed.password) {
    return { error: "API URL must not embed credentials" };
  }
  if (parsed.search || parsed.hash) {
    return { error: "API URL must not contain a query string or fragment" };
  }
  if (parsed.protocol === "http:") {
    if (!isLoopbackHost(parsed.hostname)) {
      return { error: "API URL must use https (plain http is only allowed for loopback hosts)" };
    }
  } else if (parsed.protocol !== "https:") {
    return { error: "API URL must use https" };
  }
  return { url: `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}` };
}

/** Strip terminal control sequences and bound length so server data cannot spoof the review. */
export function sanitizeForTerminal(value: string, max = MAX_FIELD_CHARS): string {
  const cleaned = value.replace(
    /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g,
    "?",
  );
  return cleaned.length > max ? `${cleaned.slice(0, max)}... (${cleaned.length} chars)` : cleaned;
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const v = (value as Record<string, unknown>)[key];
      if (v !== undefined) out[key] = canonicalize(v);
    }
    return out;
  }
  return value;
}

/** Client-side review digest over exactly the fields an officer reviews. */
export function computeReviewDigest(item: Omit<ReviewItem, "reviewDigest">): string {
  const material = canonicalize({
    v: 1,
    agentId: item.agentId,
    txId: item.txId,
    chainId: item.chainId,
    to: item.to,
    value: item.value,
    data: item.data,
    actionType: item.actionType,
    actionPayload: item.actionPayload ?? null,
  });
  return `sha256:${createHash("sha256").update(JSON.stringify(material)).digest("hex")}`;
}

function normalizeDigest(value: string): string {
  return value.trim().toLowerCase();
}

function str(value: unknown): string | null {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "bigint") return String(value);
  return null;
}

export function buildReviewItem(
  agentId: string,
  txId: string,
  detail: Record<string, unknown>,
  queueEntry: Record<string, unknown> | null,
): ReviewItem {
  const request = (detail.request as Record<string, unknown> | undefined) ?? {};
  const chainRaw = request.chainId ?? detail.chainId;
  const policyResults = Array.isArray(detail.policyResults)
    ? (detail.policyResults as ReviewItem["policyResults"])
    : [];
  const serverDigest =
    str(detail.reviewDigest) ?? (queueEntry ? str(queueEntry.reviewDigest) : null);
  const base: Omit<ReviewItem, "reviewDigest"> = {
    agentId,
    txId,
    status: str(detail.status) ?? "unknown",
    chainId: typeof chainRaw === "number" || typeof chainRaw === "string" ? chainRaw : null,
    to: str(request.to ?? detail.to),
    value: str(request.value ?? detail.value),
    data: str(request.data ?? detail.data),
    actionType: str(detail.actionType),
    actionPayload: detail.actionPayload ?? null,
    policyResults,
    createdAt: str(detail.createdAt),
    queueId: queueEntry ? str(queueEntry.queueId) : null,
    requestedAt: queueEntry ? str(queueEntry.requestedAt) : null,
    requestedBy: queueEntry
      ? (str(queueEntry.requestedBy) ??
        (queueEntry.requestedByType && queueEntry.requestedById
          ? `${String(queueEntry.requestedByType)}:${String(queueEntry.requestedById)}`
          : null))
      : null,
    serverDigest,
  };
  return { ...base, reviewDigest: serverDigest ?? computeReviewDigest(base) };
}

function summarizeCalldata(data: string | null): string {
  if (!data || data === "0x") return "(none)";
  const hex = data.startsWith("0x") ? data.slice(2) : data;
  const bytes = Math.floor(hex.length / 2);
  const selector = hex.length >= 8 ? `0x${hex.slice(0, 8)}` : "(short)";
  return `selector ${selector}, ${bytes} bytes`;
}

export function renderReview(item: ReviewItem): string[] {
  const s = (v: unknown) => sanitizeForTerminal(v === null || v === undefined ? "?" : String(v));
  const lines = [
    `agent:          ${s(item.agentId)}`,
    `txId:           ${s(item.txId)}`,
    `status:         ${s(item.status)}`,
    `chain:          ${s(item.chainId)}`,
    `target (to):    ${s(item.to)}`,
    `value (wei):    ${s(item.value ?? "0")}`,
    `action type:    ${s(item.actionType ?? "(unspecified)")}`,
    `calldata:       ${s(summarizeCalldata(item.data))}`,
  ];
  if (item.data && item.data !== "0x") lines.push(`calldata (raw): ${s(item.data)}`);
  if (item.actionPayload !== null && item.actionPayload !== undefined) {
    lines.push(`decoded:        ${s(JSON.stringify(item.actionPayload))}`);
  }
  if (item.policyResults.length > 0) {
    lines.push("policy results:");
    for (const r of item.policyResults) {
      const verdict = r.passed ? "pass" : "FAIL";
      lines.push(`  ${s(r.type ?? "?")}: ${verdict}${r.reason ? ` (${s(r.reason)})` : ""}`);
    }
  }
  lines.push(`requested by:   ${s(item.requestedBy ?? "(not reported)")}`);
  lines.push(`requested at:   ${s(item.requestedAt ?? item.createdAt ?? "(not reported)")}`);
  lines.push(
    `review digest:  ${s(item.reviewDigest)}${item.serverDigest ? " (server)" : " (client)"}`,
  );
  return lines;
}

type ApiResult = { status: number; json: Record<string, unknown> | null };

export async function runApproveCli(
  argv: string[],
  env: ApproveCliEnv,
  io: ApproveCliIo,
): Promise<ExitCode> {
  const parsed = parseApproveArgs(argv);
  if (typeof parsed === "string") {
    io.err(`error: ${parsed}`);
    io.err(USAGE);
    return EXIT.USAGE;
  }
  if (parsed.help) {
    io.out(USAGE);
    return EXIT.OK;
  }
  const [cmd, agentId, txId, extra] = parsed.positional;
  if (
    !cmd ||
    !["show", "approve", "reject"].includes(cmd) ||
    !agentId ||
    !txId ||
    extra !== undefined
  ) {
    io.err(USAGE);
    return EXIT.USAGE;
  }
  if (cmd !== "approve" && parsed.flags.comment !== undefined) {
    io.err("error: --comment is only valid with approve");
    return EXIT.USAGE;
  }
  if (cmd !== "reject" && parsed.flags.reason !== undefined) {
    io.err("error: --reason is only valid with reject");
    return EXIT.USAGE;
  }

  const urlCheck = validateApiUrl(parsed.flags["api-url"] ?? env.STEWARD_API_URL);
  if ("error" in urlCheck) {
    io.err(`error: ${urlCheck.error}`);
    return EXIT.USAGE;
  }
  const baseUrl = urlCheck.url;
  const tenantId = parsed.flags["tenant-id"] ?? env.STEWARD_TENANT_ID;

  let token: string | undefined;
  const tokenFile = parsed.flags["token-file"];
  if (tokenFile) {
    try {
      token = (await io.readFile(tokenFile)).trim();
    } catch {
      io.err("error: could not read --token-file");
      return EXIT.USAGE;
    }
  } else {
    token = env.STEWARD_TOKEN?.trim();
  }
  if (!token) {
    io.err("error: an owner/admin session token is required (STEWARD_TOKEN or --token-file)");
    return EXIT.USAGE;
  }
  if (/\s/.test(token)) {
    io.err("error: session token is malformed");
    return EXIT.USAGE;
  }
  const secret = token;

  const clean = (text: string) => sanitizeForTerminal(text.split(secret).join("[redacted]"), 300);

  async function api(
    path: string,
    init: { method?: string; body?: unknown } = {},
  ): Promise<ApiResult> {
    const headers: Record<string, string> = {
      Accept: "application/json",
      Authorization: `Bearer ${secret}`,
    };
    if (tenantId) headers["X-Steward-Tenant"] = tenantId;
    if (init.body !== undefined) headers["Content-Type"] = "application/json";
    let res: Response;
    try {
      res = await io.fetch(`${baseUrl}${path}`, {
        method: init.method ?? "GET",
        headers,
        body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
        redirect: "error",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch {
      return { status: 0, json: null };
    }
    let json: Record<string, unknown> | null = null;
    try {
      const parsedBody = (await res.json()) as unknown;
      json =
        parsedBody && typeof parsedBody === "object" && !Array.isArray(parsedBody)
          ? (parsedBody as Record<string, unknown>)
          : null;
    } catch {
      json = null;
    }
    return { status: res.status, json };
  }

  function failFromResponse(label: string, res: ApiResult): ExitCode {
    const serverMsg = typeof res.json?.error === "string" ? `: ${clean(res.json.error)}` : "";
    if (res.status === 0) {
      io.err(`${label} failed: network error or timeout`);
      return EXIT.FAIL;
    }
    io.err(`${label} failed: HTTP ${res.status}${serverMsg}`);
    if (res.status === 401) {
      io.err("hint: the session token is missing, expired, or invalid; sign in again");
      return EXIT.AUTH;
    }
    if (res.status === 403) {
      io.err(
        "hint: decisions need an owner/admin session with recent MFA, and the approver must differ from the requester",
      );
      return EXIT.AUTH;
    }
    if (res.status === 404) return EXIT.NOT_FOUND;
    if (res.status === 409) {
      io.err("hint: the transaction was already resolved or cannot be replayed; re-run show");
      return EXIT.CONFLICT;
    }
    return EXIT.FAIL;
  }

  const agentPath = `/vault/${encodeURIComponent(agentId)}`;

  async function loadReview(): Promise<ReviewItem | ExitCode> {
    const detail = await api(`${agentPath}/transactions/${encodeURIComponent(txId!)}`);
    if (detail.status !== 200 || detail.json?.ok !== true) {
      return failFromResponse("fetch transaction", detail);
    }
    const detailData = detail.json.data;
    if (!detailData || typeof detailData !== "object") {
      io.err("fetch transaction failed: unexpected response shape");
      return EXIT.FAIL;
    }
    let queueEntry: Record<string, unknown> | null = null;
    for (let page = 0; page < MAX_PENDING_PAGES && !queueEntry; page++) {
      const res = await api(
        `${agentPath}/pending?limit=${PENDING_PAGE_SIZE}&offset=${page * PENDING_PAGE_SIZE}`,
      );
      if (res.status !== 200 || res.json?.ok !== true) {
        return failFromResponse("fetch approval queue", res);
      }
      const data = res.json.data as unknown;
      const rows: Record<string, unknown>[] = Array.isArray(data)
        ? data
        : Array.isArray((data as Record<string, unknown> | null)?.approvals)
          ? ((data as Record<string, unknown>).approvals as Record<string, unknown>[])
          : [];
      queueEntry =
        rows.find((row) => {
          const tx = row?.transaction as Record<string, unknown> | undefined;
          return tx?.id === txId || row?.txId === txId;
        }) ?? null;
      if (rows.length < PENDING_PAGE_SIZE) break;
    }
    const item = buildReviewItem(
      agentId!,
      txId!,
      detailData as Record<string, unknown>,
      queueEntry,
    );
    if (!queueEntry || item.status !== "pending") {
      return failNotPending(item);
    }
    return item;
  }

  function failNotPending(item: ReviewItem): ExitCode {
    io.err(
      `transaction ${clean(item.txId)} is not awaiting approval (status: ${clean(item.status)}); it may already be resolved`,
    );
    return EXIT.CONFLICT;
  }

  const first = await loadReview();
  if (typeof first === "number") return first;
  io.out("--- pending transaction review ---");
  for (const line of renderReview(first)) io.out(line);
  if (cmd === "show") return EXIT.OK;

  const verb = cmd === "approve" ? "approve" : "reject";
  const confirmDigest = parsed.flags["confirm-digest"];
  if (confirmDigest !== undefined) {
    if (normalizeDigest(confirmDigest) !== normalizeDigest(first.reviewDigest)) {
      io.err(`refused: --confirm-digest does not match the review digest; nothing was sent`);
      return EXIT.ABORTED;
    }
  } else {
    const answer = await io.readLine(`${verb} this transaction? type "y" to confirm [y/N]: `);
    const normalized = answer?.trim().toLowerCase();
    if (normalized !== "y" && normalized !== "yes") {
      io.err(`aborted: no explicit confirmation; nothing was sent`);
      return EXIT.ABORTED;
    }
  }

  // Re-fetch right before deciding: the confirmed digest must still describe what is pending.
  const current = await loadReview();
  if (typeof current === "number") return current;
  if (normalizeDigest(current.reviewDigest) !== normalizeDigest(first.reviewDigest)) {
    io.err("refused: the transaction changed after it was reviewed; nothing was sent");
    return EXIT.ABORTED;
  }

  const body: Record<string, unknown> = { reviewDigest: first.reviewDigest };
  if (cmd === "approve" && parsed.flags.comment) body.comment = parsed.flags.comment;
  if (cmd === "reject" && parsed.flags.reason) body.reason = parsed.flags.reason;
  const decision = await api(`${agentPath}/${verb}/${encodeURIComponent(txId)}`, {
    method: "POST",
    body,
  });
  if (decision.status !== 200 || decision.json?.ok !== true) {
    if (decision.status >= 200 && decision.status < 300) {
      const msg = typeof decision.json?.error === "string" ? `: ${clean(decision.json.error)}` : "";
      io.err(`${verb} not confirmed: HTTP ${decision.status}${msg}`);
      io.err("hint: reconcile the transaction before retrying");
      return EXIT.FAIL;
    }
    return failFromResponse(verb, decision);
  }
  if (cmd === "approve") {
    const data = (decision.json.data as Record<string, unknown> | undefined) ?? {};
    const hash = str(data.txHash);
    io.out(`approved txId=${clean(txId)}${hash ? ` txHash=${clean(hash)}` : ""}`);
  } else {
    io.out(`rejected txId=${clean(txId)}`);
  }
  return EXIT.OK;
}
