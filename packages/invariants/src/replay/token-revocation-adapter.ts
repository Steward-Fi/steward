import { RedisRevocationStore, RevocationUnavailableError } from "@stwd/auth";
import { withRuntimeEnvironment } from "@stwd/shared/runtime-env";
import { asInt, asRecord, asStr, type ItfTrace, ReplayDivergence } from "./itf";

export const REVOCATION_MUTANTS = [
  "revocation_memory",
  "revocation_allow_error",
  "revocation_ack_error",
] as const;
export type RevocationMutant = (typeof REVOCATION_MUTANTS)[number];

export async function replayRevocation(
  traces: readonly ItfTrace[],
  mutant: RevocationMutant | "none",
) {
  const outcomes: Record<string, number> = {};
  let steps = 0;
  for (const trace of traces) {
    let up = true;
    const keys = new Map<string, string>();
    function requireUp() {
      if (!up) throw new Error("offline");
    }
    const redis = {
      async get(key: string) {
        requireUp();
        return keys.get(key) ?? null;
      },
      async set(key: string, value: string) {
        requireUp();
        keys.set(key, value);
        return "OK";
      },
      // Fixed issuance cutoff; Lua monotonicity is exercised against real Redis.
      async eval(_script: string, _count: number, ...args: (string | number)[]) {
        requireUp();
        keys.set(String(args[1]), String(args[2]));
        return args[2];
      },
    };
    // Node 0 loses transport; node 1 loses the binding entirely.
    const fresh = (node: number) => {
      const store = new RedisRevocationStore(() => (!up && node === 1 ? null : redis));
      const check = store.isRevoked.bind(store),
        revoke = store.revokeToken.bind(store);
      if (mutant === "revocation_allow_error")
        store.isRevoked = (key) => check(key).catch(() => false);
      if (mutant === "revocation_ack_error")
        store.revokeToken = (key, exp) => revoke(key, exp).catch(() => undefined);
      return store;
    };
    const nodes = [fresh(0), fresh(1)];
    for (const { index, vars } of trace.states.slice(1)) {
      const e = asRecord(vars.event, "event"),
        op = asStr(e.op, "op"),
        k = asStr(e.kind, "kind"),
        n = asInt(e.node, "node");
      const store = nodes[n];
      // Mutate the posture at the actual resolver, never the observed verdict.
      const actual = await withRuntimeEnvironment(
        { NODE_ENV: mutant === "revocation_memory" ? "development" : "production" },
        async () => {
          try {
            if (op === "restart") nodes[n] = fresh(n);
            else if (op === "up" || op === "down") up = op === "up";
            else if (op === "revoke") {
              if (k === "jti") await store.revokeToken(k, Date.now() + 60000);
              else if (k === "user") await store.revokeUserTokens(k, 100);
              else await store.revokeAgentTokens(k, 100);
              return "ok";
            } else if (op === "check") {
              const denied =
                k === "jti"
                  ? await store.isRevoked(k)
                  : (k === "user"
                      ? await store.getUserRevokedBefore(k)
                      : await store.getAgentRevokedBefore(k)) === 100;
              return denied ? "denied" : "allowed";
            } else throw new Error("unexpected revocation operation");
            return "idle";
          } catch (error) {
            if (error instanceof RevocationUnavailableError) return "503";
            throw error;
          }
        },
      );
      if (actual !== e.result)
        throw new ReplayDivergence(
          `[token_revocation] divergence ${trace.source}:${index} ${op}/${k}: ${actual}, model ${String(e.result)}`,
        );
      const key = `${op}:${actual}`;
      outcomes[key] = (outcomes[key] ?? 0) + 1;
      steps++;
    }
  }
  return { steps, outcomes };
}
