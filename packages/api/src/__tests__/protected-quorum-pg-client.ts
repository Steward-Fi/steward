import { type createDb, withRequestDatabase } from "@stwd/db";
import { type ExternalKeySignTransactionRequest, Vault } from "@stwd/vault";
import { Hono } from "hono";
import { keccak256 } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { correlationId } from "../middleware/correlation";
import type { AppVariables } from "../services/context";

export const ERROR_CODE_HEADER = "x-test-error-code";

/**
 * Fixed fixture codes the mounted stack throws as a bare message or a
 * `CODE: detail` prefix: the request membrane, the RLS tenant/user context
 * and the lock-order checker (whose class name already says so). Only these
 * cross as-is; any other token, however code-shaped, could be data.
 */
export const KNOWN_FIXTURE_ERROR_CODES: ReadonlySet<string> = new Set([
  "REQUEST_DATABASE_CONTEXT_CLOSED",
  "REQUEST_DATABASE_CONTEXT_INVALID",
  "REQUEST_DATABASE_CONTEXT_NESTED",
  "REQUEST_DATABASE_REFLECTION_UNAVAILABLE",
  "LOCK_ORDER_VIOLATION",
  "RLS_USER_CONTEXT_INVALID",
  "RLS_TENANT_AUTHORITY_INVALID",
  "RLS_TENANT_CONTEXT_INVALID",
  "RLS_TENANT_CONTEXT_NOT_BOUND",
  "RLS_TENANT_DATABASE_CONTEXT_MISMATCH",
  "RLS_TENANT_DATABASE_CONTEXT_NESTED",
  "RLS_TENANT_DATABASE_CONTEXT_REQUIRED",
  "RLS_TENANT_RAW_SQL_UNAVAILABLE",
  "RLS_TENANT_TRANSACTION_NESTED",
]);

/** Safe error identifier: an allowlisted fixture code, else the class name. */
export function errorCode(error: unknown): string {
  if (!(error instanceof Error)) return typeof error;
  const prefix = error.message.split(":", 1)[0] ?? "";
  if (KNOWN_FIXTURE_ERROR_CODES.has(prefix)) return prefix;
  return error.constructor.name.slice(0, 64);
}

/**
 * Production (withWorkerRequestDatabase) creates a fresh driver handle per
 * request, so every request has its own getDatabaseIdentity() root. Concurrent
 * harness requests share one pool; give each a distinct, transparent handle
 * over it so request-scoped state (the vault override) cannot leak between or
 * be torn down under an overlapping request. The membrane fix in packages/db
 * does not depend on this wrapper.
 */
export function requestScopedHandle<T extends object>(db: T): T {
  return new Proxy(db, {});
}

/** Only external custody is replaced. The route authenticates a real bearer,
 * the governed gateway consumes a real permit and raw vault checks lineage. */
export async function protectedQuorumPgClient(
  db: ReturnType<typeof createDb>["db"],
  privateKey: `0x${string}`,
  called: (
    event: "enter" | "accepted",
    request: ExternalKeySignTransactionRequest,
  ) => Promise<void>,
) {
  const [
    { tenantAuth, _withVaultOverrideForTests },
    { vaultRoutes },
    { agentRoutes },
    { webhookRoutes },
    { intentRoutes },
  ] = await Promise.all([
    import("../services/context"),
    import("../routes/vault"),
    import("../routes/agents"),
    import("../routes/webhooks"),
    import("../routes/intents"),
  ]);
  const account = privateKeyToAccount(privateKey);
  const raw = new Vault({
    masterPassword: process.env.STEWARD_MASTER_PASSWORD!,
    externalKeyCustodyProvider: {
      id: "quorum-test",
      contractVersion: 2,
      registerKeyHandle: async () => {
        throw new Error("Unexpected registration");
      },
      async signTransaction(req) {
        if (req.address !== account.address) throw new Error("Unexpected signer call");
        await called("enter", req);
        const result = await account.signTransaction({
          type: "legacy",
          to: req.to as `0x${string}`,
          value: BigInt(req.value),
          data: req.data as `0x${string}`,
          chainId: req.chainId,
          gas: 21000n,
          nonce: req.nonce!,
          gasPrice: 1n,
        });
        if (req.broadcast) {
          const hash = keccak256(result);
          if (!req.onPreparedBroadcast) throw new Error("Missing protected checkpoint");
          await req.onPreparedBroadcast(hash);
          await called("accepted", req);
          return { result: hash, broadcast: true };
        }
        await called("accepted", req);
        return { result, broadcast: false };
      },
    },
  });
  const mounted = new Hono<{ Variables: AppVariables }>();
  mounted.use("*", correlationId);
  // Keep the 500 the production handler returns, but surface a diagnosable
  // code to the test. Only an allowlisted fixture code or the error class name
  // crosses; never the message body, which may carry SQL or secrets.
  mounted.onError(
    (error) =>
      new Response(null, { status: 500, headers: { [ERROR_CODE_HEADER]: errorCode(error) } }),
  );
  mounted.use("*", (c, next) =>
    tenantAuth(c, async () => {
      await next();
      if (c.req.header("x-test-rollback") === "yes") throw new Error("Test rollback of R");
    }),
  );
  mounted.route("/vault", vaultRoutes);
  mounted.route("/agents", agentRoutes);
  mounted.route("/webhooks", webhookRoutes);
  mounted.route("/intents", intentRoutes);
  const run = <T>(fn: () => Promise<T>) =>
    withRequestDatabase(requestScopedHandle(db), () => _withVaultOverrideForTests(raw, fn));
  return {
    raw,
    run,
    request: (
      path: string,
      token: string,
      tenantId: string,
      body: unknown,
      options: { rollback?: boolean; method?: string } = {},
    ) =>
      run(async () =>
        mounted.request(path, {
          method: options.method ?? "POST",
          headers: {
            authorization: `Bearer ${token}`,
            "X-Steward-Tenant": tenantId,
            "content-type": "application/json",
            "Idempotency-Key": crypto.randomUUID(),
            "x-test-rollback": options.rollback ? "yes" : "no",
          },
          body: JSON.stringify(body),
        }),
      ),
  };
}
