import { expect } from "bun:test";

/**
 * Durable non-Solana accounting fails closed when Redis is configured for the
 * process but not connected (vault-accounting-effects.ts): the effect stays
 * pending and a protected retry answers 503. The deployable server and the
 * Worker connect before serving. Suites that mount the routes in-process must
 * do the same, or a configured run (the Integration job sets REDIS_URL)
 * exercises only the outage path.
 */
export function redisConfiguredForRun(): boolean {
  return Boolean(process.env.REDIS_URL) || process.env.REDIS_DRIVER === "upstash";
}

/** Connect the API's own Redis binding when the run configures one. A
 * configured backend that cannot connect is a broken fixture, not a skip. */
export async function connectConfiguredRedis(): Promise<boolean> {
  const { initRedis, isRedisConfigured } = await import("../middleware/redis");
  if (!isRedisConfigured()) return false;
  if (!(await initRedis())) {
    throw new Error("Redis is configured for this run but the API client did not connect");
  }
  return true;
}

export async function disconnectConfiguredRedis(): Promise<void> {
  const { shutdownRedis } = await import("../middleware/redis");
  const { disconnectRedis } = await import("@stwd/redis");
  await shutdownRedis();
  await disconnectRedis();
}

async function connectedClient() {
  const { getRedisClient } = await import("../middleware/redis");
  const client = getRedisClient();
  if (!client) throw new Error("Configured Redis client is not connected");
  return client;
}

/** Remove every spend and aggregation key this agent owns. */
export async function clearAgentAccounting(agentId: string): Promise<void> {
  if (!redisConfiguredForRun()) return;
  const client = await connectedClient();
  for (const prefix of [`spend:${agentId}:`, `agg:${agentId}:`]) {
    let cursor = "0";
    do {
      const [next, keys] = await client.scan(cursor, "MATCH", `${prefix}*`, "COUNT", 500);
      if (keys.length > 0) await client.del(...keys);
      cursor = String(next);
    } while (cursor !== "0");
  }
}

/** What the durable accounting effect for one transaction wrote to Redis. */
export async function readAgentAccounting(
  agentId: string,
  txId: string,
  occurredAt: Date = new Date(),
) {
  const client = await connectedClient();
  const eventId = `vault:${txId}`;
  // The debit lands in the UTC day bucket of the persisted occurrence time.
  const day = occurredAt.toISOString().slice(0, 10);
  const [aggregationMarker, spendMarker, txCount, spendUnits] = await Promise.all([
    client.get(`agg:${agentId}:event:${eventId}`),
    client.get(`spend:${agentId}:event:${eventId}`),
    client.zcard(`agg:${agentId}:count:agent:`),
    client.hget(`spend:${agentId}:day:${day}`, "total"),
  ]);
  return {
    aggregationRecorded: aggregationMarker === "1",
    spendRecorded: spendMarker === "1",
    txCount,
    spendUnits: Number(spendUnits ?? 0),
  };
}

/**
 * Assert the accounting effect reached Redis exactly once. `spend` is false
 * for a zero-value transfer, which aggregates but has no USD debit to record.
 * Repeating the assertion after a retry proves event-id dedup: the counters
 * and markers do not move.
 */
export async function expectAccountingRecordedOnce(
  agentId: string,
  txId: string,
  options: { spend: boolean; occurredAt?: Date },
): Promise<void> {
  if (!redisConfiguredForRun()) return;
  const recorded = await readAgentAccounting(agentId, txId, options.occurredAt);
  expect(recorded).toEqual({
    aggregationRecorded: true,
    spendRecorded: options.spend,
    txCount: 1,
    spendUnits: options.spend ? expect.any(Number) : 0,
  });
  if (options.spend) expect(recorded.spendUnits).toBeGreaterThan(0);
}
