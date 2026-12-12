import { type createDb, withRequestDatabase } from "@stwd/db";
import { type ExternalKeySignTransactionRequest, Vault } from "@stwd/vault";
import { Hono } from "hono";
import { keccak256 } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { correlationId } from "../middleware/correlation";
import type { AppVariables } from "../services/context";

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
  mounted.onError(() => new Response(null, { status: 500 }));
  mounted.use("*", (c, next) =>
    tenantAuth(c, async () => {
      await next();
      if (c.req.header("x-test-rollback") === "yes") throw new Error("Test rollback of R");
    }),
  );
  mounted.route("/vault", vaultRoutes);
  mounted.route("/agents", agentRoutes);
  const run = <T>(fn: () => Promise<T>) =>
    withRequestDatabase(new Proxy(db, {}), () => _withVaultOverrideForTests(raw, fn));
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
