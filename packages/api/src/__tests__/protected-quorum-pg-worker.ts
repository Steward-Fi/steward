/** A disposable worker for the SIGKILL schedules. Only phase names and the
 * request backend pid cross IPC; never print the bearer or connection URL. */
import { createDb, getDb } from "@stwd/db";
import { observeProtectedVoteForTests } from "@stwd/vault/src/protected-claim";
import { sql } from "drizzle-orm";
import { protectedQuorumPgClient } from "./protected-quorum-pg-client";

async function main() {
  if (process.env.NODE_ENV !== "test" || !process.send)
    throw new Error("Restricted test worker required");
  const config = (await Bun.stdin.json()) as {
    stop: "committed" | "accepted";
    key: `0x${string}`;
    token: string;
    tenantId: string;
    path: string;
    digest: string;
  };
  const { db, client } = createDb(undefined, {
    max: 2,
    lockTimeoutMs: 5000,
    connectTimeoutSeconds: 5,
  });
  const signal = async (phase: string) => {
    const rows = await getDb().execute(sql`select pg_backend_pid() as pid`);
    process.send!({ phase, pid: Number(rows[0]?.pid) });
    if (phase === config.stop) await new Promise<void>(() => {});
  };
  try {
    const mounted = await protectedQuorumPgClient(db, config.key, signal);
    await observeProtectedVoteForTests(signal, () =>
      mounted.request(config.path, config.token, config.tenantId, { reviewDigest: config.digest }),
    );
  } finally {
    await client.end({ timeout: 1 });
  }
}
main().catch(() => {
  process.stderr.write("Protected quorum worker failed\n");
  process.exitCode = 1;
});
