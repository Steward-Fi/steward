/**
 * Local Bun.serve mock of the vault review/decision routes used by approve-cli tests.
 */

export const TOKEN = "sess.SECRET-TOKEN-DO-NOT-ECHO.0123456789";
export const TENANT = "tenant-1";
export const AGENT = "agent-1";
export const TX = "tx-1";
export const TARGET = "0x1111111111111111111111111111111111111111";
export const CALLDATA = `0xa9059cbb${"0".repeat(24)}${"2".repeat(40)}${"0".repeat(63)}1`;

export type SeenRequest = { method: string; path: string; body: unknown; auth: string | null };

export interface MockApiOptions {
  /** Status served for GET transaction detail. */
  detailStatus?: number;
  /** Status served for the decision POST (approve/reject). */
  decisionStatus?: number;
  decisionError?: string;
  /** Transaction status reported by the detail route. */
  txStatus?: string;
  /** Omit the tx from the approval queue (already resolved). */
  notQueued?: boolean;
  /** Server-provided review digest; omitted when undefined. */
  serverDigest?: string;
  /** Mutate the value after the Nth detail fetch (1-based) to simulate a swap. */
  mutateAfterDetailFetch?: number;
  /** Error message echoed by the server (used to prove token redaction). */
  echoTokenInError?: boolean;
}

export function startMockApi(opts: MockApiOptions = {}) {
  const seen: SeenRequest[] = [];
  let detailFetches = 0;
  const server = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    async fetch(req) {
      const url = new URL(req.url);
      const body = req.method === "POST" ? await req.json().catch(() => null) : null;
      const auth = req.headers.get("authorization");
      seen.push({ method: req.method, path: url.pathname, body, auth });
      const json = (status: number, b: unknown) => Response.json(b, { status });
      if (auth !== `Bearer ${TOKEN}`) {
        return json(401, {
          ok: false,
          error: opts.echoTokenInError ? `bad token ${auth ?? ""}` : "Unauthorized",
        });
      }
      if (req.headers.get("x-steward-tenant") !== TENANT) {
        return json(403, { ok: false, error: "tenant mismatch" });
      }
      const base = `/vault/${AGENT}`;
      if (req.method === "GET" && url.pathname === `${base}/transactions/${TX}`) {
        detailFetches++;
        if (opts.detailStatus && opts.detailStatus !== 200) {
          return json(opts.detailStatus, { ok: false, error: "Transaction not found" });
        }
        const swapped =
          opts.mutateAfterDetailFetch !== undefined && detailFetches > opts.mutateAfterDetailFetch;
        return json(200, {
          ok: true,
          data: {
            id: TX,
            agentId: AGENT,
            status: opts.txStatus ?? "pending",
            request: {
              agentId: AGENT,
              tenantId: TENANT,
              to: TARGET,
              value: swapped ? "999000000000000000000" : "1000000000000000",
              data: CALLDATA,
              chainId: 8453,
            },
            policyResults: [
              { policyId: "p1", type: "spending-limit", passed: true },
              { policyId: "p2", type: "approved-addresses", passed: false, reason: "needs review" },
            ],
            createdAt: "2026-12-01T10:00:00.000Z",
            actionType: "transfer",
            actionPayload: { token: "native", amount: "0.001" },
            ...(opts.serverDigest ? { reviewDigest: opts.serverDigest } : {}),
          },
        });
      }
      if (req.method === "GET" && url.pathname === `${base}/pending`) {
        return json(200, {
          ok: true,
          data: {
            approvals: opts.notQueued
              ? []
              : [
                  {
                    queueId: "q-1",
                    status: "pending",
                    requestedAt: "2026-12-01T10:00:01.000Z",
                    requestedByType: "agent",
                    requestedById: AGENT,
                    transaction: { id: TX, agentId: AGENT, status: "pending" },
                  },
                ],
            limit: 100,
            offset: 0,
          },
        });
      }
      if (
        req.method === "POST" &&
        (url.pathname === `${base}/approve/${TX}` || url.pathname === `${base}/reject/${TX}`)
      ) {
        const status = opts.decisionStatus ?? 200;
        if (status !== 200) {
          return json(status, { ok: false, error: opts.decisionError ?? "refused" });
        }
        if (url.pathname.includes("/approve/")) {
          return json(200, { ok: true, data: { txId: TX, txHash: "0xfeedbeef" } });
        }
        return json(200, { ok: true });
      }
      return json(404, { ok: false, error: "not found" });
    },
  });
  return {
    url: `http://127.0.0.1:${server.port}`,
    seen,
    decisionPosts: () => seen.filter((s) => s.method === "POST"),
    stop: () => server.stop(true),
  };
}
