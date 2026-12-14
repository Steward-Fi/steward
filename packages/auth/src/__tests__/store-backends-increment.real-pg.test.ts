import { expect, it } from "bun:test";
import { Redis } from "ioredis";

import {
  MemoryBackend,
  NamespacedStoreBackend,
  PostgresBackend,
  RedisBackend,
  type StoreBackend,
} from "../store-backends";

async function checkCounter(store: StoreBackend) {
  const key = "failures";
  try {
    const counts = await Promise.all(Array.from({ length: 8 }, () => store.increment(key, 60_000)));
    expect(counts.sort((a, b) => a - b)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    expect(await store.get(key)).toBe("8");
    // Shorten a live counter's TTL to distinguish a sliding expiry from SET NX.
    expect(await store.increment(key, 50)).toBe(9);
    await Bun.sleep(100);
    expect(await store.increment(key, 60_000)).toBe(1);
    expect(await store.get(key)).toBe("1");
  } finally {
    await store.delete(key);
  }
}

it("MemoryBackend increments atomically with sliding expiry and namespace isolation", async () => {
  const backend = new MemoryBackend();
  try {
    await backend.set("failures", "42", 60_000);
    await checkCounter(new NamespacedStoreBackend(backend, "mfa"));
    expect(await backend.get("failures")).toBe("42");
  } finally {
    backend.destroy();
  }
});

it.skipIf(!process.env.REDIS_URL)(
  "RedisBackend increments atomically with sliding expiry",
  async () => {
    const redis = new Redis(process.env.REDIS_URL!);
    try {
      await checkCounter(new RedisBackend(redis, `counter:${crypto.randomUUID()}:`));
    } finally {
      await redis.quit();
    }
  },
);

it.skipIf(!process.env.DATABASE_URL)(
  "PostgresBackend increments atomically with sliding expiry",
  async () => {
    await checkCounter(new PostgresBackend(`counter:${crypto.randomUUID()}`));
  },
);
