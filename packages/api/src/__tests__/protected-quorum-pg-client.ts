import { type createDb, withRequestDatabase } from "@stwd/db";
import { type ExternalKeySignTransactionRequest, Vault } from "@stwd/vault";
import { Hono } from "hono";
import { keccak256 } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { correlationId } from "../middleware/correlation";
import type { AppVariables } from "../services/context";

export const ERROR_CODE_HEADER = "x-test-error-code";

/** Safe error identifier: a leading UPPER_SNAKE code, else the class name. */
export function errorCode(error: unknown): string {
  const message = error instanceof Error ? error.message : "";
  const code = /^[A-Z][A-Z0-9_]{2,63}(?=$|:)/.exec(message)?.[0];
  if (code) return code;
  return error instanceof Error ? error.constructor.name.slice(0, 64) : typeof error;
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
  const [{ tenantAuth, _withVaultOverrideForTests }, { vaultRoutes }, { agentRoutes }] =
    await Promise.all([
      import("../services/context"),
      import("../routes/vault"),
      import("../routes/agents"),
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
  // code to the test. Only an UPPER_SNAKE code prefix or the error class name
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
