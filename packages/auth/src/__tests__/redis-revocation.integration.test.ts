import { afterAll, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Redis } from "ioredis";
import { RedisRevocationStore, RevocationUnavailableError } from "../revocation";
import { MONOTONIC_REVOCATION_SCRIPT } from "../revocation-script";

const redisUrl = process.env.REDIS_URL;
const redisTest = redisUrl ? test : test.skip;
const redis = redisUrl
  ? new Redis(redisUrl, { enableReadyCheck: true, maxRetriesPerRequest: 1 })
  : null;

afterAll(async () => {
  if (redis) await redis.quit();
});

describe("Redis revocation line monotonicity", () => {
  redisTest("never lowers the latest value or shortens its TTL", async () => {
    if (!redis) throw new Error("REDIS_URL is required");

    const suffix = crypto.randomUUID();
    const latestKey = `test:revocation:${suffix}:latest`;
    const markerKey = (line: number) => `test:revocation:${suffix}:marker:${line}`;

    try {
      expect(
        await redis.eval(MONOTONIC_REVOCATION_SCRIPT, 2, markerKey(200), latestKey, 200, 10_000),
      ).toBe(200);
      expect(
        await redis.eval(MONOTONIC_REVOCATION_SCRIPT, 2, markerKey(100), latestKey, 100, 100),
      ).toBe(200);

      expect(await redis.get(latestKey)).toBe("200");
      expect(await redis.pttl(latestKey)).toBeGreaterThan(8_000);
      expect(await redis.pttl(markerKey(100))).toBeGreaterThan(8_000);

      expect(
        await redis.eval(MONOTONIC_REVOCATION_SCRIPT, 2, markerKey(300), latestKey, 300, 1_000),
      ).toBe(300);
      expect(await redis.get(latestKey)).toBe("300");
      expect(await redis.pttl(latestKey)).toBeGreaterThan(8_000);
      expect(await redis.pttl(markerKey(300))).toBeGreaterThan(8_000);

      await redis.persist(latestKey);
      expect(
        await redis.eval(MONOTONIC_REVOCATION_SCRIPT, 2, markerKey(400), latestKey, 400, 100),
      ).toBe(400);
      expect(await redis.get(latestKey)).toBe("400");
      expect(await redis.pttl(latestKey)).toBe(-1);
      expect(await redis.pttl(markerKey(400))).toBe(-1);
    } finally {
      await redis.del(markerKey(100), markerKey(200), markerKey(300), markerKey(400), latestKey);
    }
  });
});

// Never terminate the service supplied in REDIS_URL. The destructive probe
// owns a private Redis with no TCP listener and a unique Unix socket.
const binary = process.env.STEWARD_TEST_REDIS_SERVER;
(binary ? test : test.skip)(
  "revocation survives replica replacement and fails closed after Redis dies",
  async () => {
    const dir = mkdtempSync(join(tmpdir(), "rv-"));
    const path = join(dir, "redis.sock");
    const name = `revocation-${crypto.randomUUID()}`;
    const docker = binary === "docker";
    const command = docker
      ? [
          "docker",
          "run",
          "--rm",
          "--name",
          name,
          "--network",
          "none",
          "--user",
          `${process.getuid?.()}:${process.getgid?.()}`,
          "-v",
          `${dir}:/data`,
          "redis:7-alpine",
          "redis-server",
        ]
      : [String(binary)];
    const server = Bun.spawn(
      [
        ...command,
        "--port",
        "0",
        "--unixsocket",
        docker ? "/data/redis.sock" : path,
        "--save",
        "",
        "--appendonly",
        "no",
      ],
      { cwd: dir, stdout: "ignore" },
    );
    const clients: Redis[] = [];
    function instance() {
      const client = new Redis({ path, retryStrategy: () => null, maxRetriesPerRequest: 0 });
      clients.push(client);
      return new RedisRevocationStore(() => client);
    }
    try {
      for (let i = 0; i < 500 && !existsSync(path) && server.exitCode === null; i++)
        await Bun.sleep(20);
      expect(existsSync(path)).toBe(true);
      const a = instance(),
        b = instance();
      expect(await b.isRevoked("j")).toBe(false);
      await a.revokeToken("j", Date.now() + 60000);
      await a.revokeAgentTokens("a", 123);
      await a.revokeUserTokens("u", 456);
      clients[0].disconnect();
      for (const reader of [b, instance()]) {
        expect(await reader.isRevoked("j")).toBe(true);
        expect(await reader.getAgentRevokedBefore("a")).toBe(123);
        expect(await reader.getUserRevokedBefore("u")).toBe(456);
      }
      if (docker) expect(Bun.spawnSync(["docker", "kill", name]).exitCode).toBe(0);
      else server.kill("SIGKILL");
      await server.exited;
      await expect(b.isRevoked("j")).rejects.toBeInstanceOf(RevocationUnavailableError);
      await expect(b.revokeToken("other", Date.now() + 60000)).rejects.toBeInstanceOf(
        RevocationUnavailableError,
      );
    } finally {
      for (const client of clients) client.disconnect();
      if (docker && server.exitCode === null) Bun.spawnSync(["docker", "rm", "-f", name]);
      if (server.exitCode === null) server.kill();
      await server.exited;
      rmSync(dir, { recursive: true, force: true });
    }
  },
  20000,
);
