/**
 * Access-token revocation store.
 *
 * Design: user access tokens are short-lived (15m) so logout revocation is
 * mostly defense-in-depth; high-value agent tokens keep their existing longer
 * TTL and use a server-side revocation line. Workers and production require
 * shared Redis. Memory is only for explicitly local, unconfigured runtimes.
 */

import { assertRedisUrlTls, getRedis, type IoredisLike } from "@stwd/redis";
import { runtimeEnvironmentValue as env } from "@stwd/shared/runtime-env";
import { Redis } from "ioredis";
import { MONOTONIC_REVOCATION_SCRIPT } from "./revocation-script";

export class TokenRevokedError extends Error {
  constructor(message = "Token has been revoked") {
    super(message);
    this.name = "TokenRevokedError";
  }
}

type ExpiresAt = Date | number;

export interface RevocationStore {
  revokeToken(jti: string, expiresAt: ExpiresAt): Promise<void>;
  isRevoked(jti: string): Promise<boolean>;
  revokeAgentTokens(agentId: string, issuedBefore?: number, expiresAt?: ExpiresAt): Promise<number>;
  getAgentRevokedBefore(agentId: string): Promise<number | null>;
  revokeUserTokens(userId: string, issuedBefore?: number, expiresAt?: ExpiresAt): Promise<number>;
  getUserRevokedBefore(userId: string): Promise<number | null>;
}

function toMillis(value: ExpiresAt): number {
  return value instanceof Date ? value.getTime() : value > 10_000_000_000 ? value : value * 1000;
}

function ttlMs(expiresAt: ExpiresAt, now = Date.now()): number {
  return Math.max(0, toMillis(expiresAt) - now);
}

const DEFAULT_AGENT_REVOCATION_TTL_MS = 30 * 24 * 60 * 60 * 1000;

class InMemoryRevocationStore implements RevocationStore {
  private readonly revokedJtis = new Map<string, number>();
  private readonly agentIssuedBefore = new Map<
    string,
    { issuedBefore: number; expiresAtMs: number }
  >();
  private readonly userIssuedBefore = new Map<
    string,
    { issuedBefore: number; expiresAtMs: number }
  >();

  async revokeToken(jti: string, expiresAt: ExpiresAt): Promise<void> {
    const expiresAtMs = toMillis(expiresAt);
    if (expiresAtMs <= Date.now()) return;
    this.revokedJtis.set(jti, expiresAtMs);
  }

  async isRevoked(jti: string): Promise<boolean> {
    const expiresAtMs = this.revokedJtis.get(jti);
    if (!expiresAtMs) return false;
    if (expiresAtMs <= Date.now()) {
      this.revokedJtis.delete(jti);
      return false;
    }
    return true;
  }

  async revokeAgentTokens(
    agentId: string,
    issuedBefore = Math.floor(Date.now() / 1000),
    expiresAt: ExpiresAt = Date.now() + DEFAULT_AGENT_REVOCATION_TTL_MS,
  ): Promise<number> {
    const expiresAtMs = toMillis(expiresAt);
    const existing = this.agentIssuedBefore.get(agentId);
    const active = existing && existing.expiresAtMs > Date.now() ? existing : null;
    const effectiveIssuedBefore = Math.max(active?.issuedBefore ?? -1, issuedBefore);
    this.agentIssuedBefore.set(agentId, {
      issuedBefore: effectiveIssuedBefore,
      expiresAtMs: Math.max(active?.expiresAtMs ?? -1, expiresAtMs),
    });
    return effectiveIssuedBefore;
  }

  async getAgentRevokedBefore(agentId: string): Promise<number | null> {
    const entry = this.agentIssuedBefore.get(agentId);
    if (!entry) return null;
    if (entry.expiresAtMs <= Date.now()) {
      this.agentIssuedBefore.delete(agentId);
      return null;
    }
    return entry.issuedBefore;
  }

  async revokeUserTokens(
    userId: string,
    issuedBefore = Math.floor(Date.now() / 1000),
    expiresAt: ExpiresAt = Date.now() + DEFAULT_AGENT_REVOCATION_TTL_MS,
  ): Promise<number> {
    const expiresAtMs = toMillis(expiresAt);
    const existing = this.userIssuedBefore.get(userId);
    const active = existing && existing.expiresAtMs > Date.now() ? existing : null;
    const effectiveIssuedBefore = Math.max(active?.issuedBefore ?? -1, issuedBefore);
    this.userIssuedBefore.set(userId, {
      issuedBefore: effectiveIssuedBefore,
      expiresAtMs: Math.max(active?.expiresAtMs ?? -1, expiresAtMs),
    });
    return effectiveIssuedBefore;
  }

  async getUserRevokedBefore(userId: string): Promise<number | null> {
    const entry = this.userIssuedBefore.get(userId);
    if (!entry) return null;
    if (entry.expiresAtMs <= Date.now()) {
      this.userIssuedBefore.delete(userId);
      return null;
    }
    return entry.issuedBefore;
  }
}

export class RevocationUnavailableError extends Error {
  constructor(cause?: unknown) {
    super("Shared token revocation store unavailable", { cause });
    this.name = "RevocationUnavailableError";
  }
}

export function revocationRequiresRedis(): boolean {
  const mode = env("NODE_ENV");
  return (
    env("STEWARD_RUNTIME") === "workers" ||
    !(
      mode === "development" ||
      mode === "test" ||
      (!mode && env("STEWARD_EMBEDDED") === "true" && env("STEWARD_DB_MODE") === "pglite")
    )
  );
}

export function assertRevocationReady(connected: boolean): void {
  if (!connected && revocationRequiresRedis()) {
    throw new Error("Token revocation requires reachable Redis (REDIS_URL or configured Upstash)");
  }
}

function parseLine(value: unknown): number {
  if (
    (typeof value !== "number" && typeof value !== "string") ||
    !/^\d+$/.test(String(value)) ||
    !Number.isSafeInteger(Number(value))
  )
    throw new Error("Invalid Redis revocation line");
  return Number(value);
}

type Backend = Pick<IoredisLike, "set" | "get" | "eval">;

let native: { url: string; client: Redis } | undefined;
function configuredRedis(): Backend | null {
  // Workers use the request-bound resolver installed by the API, never the
  // isolate's process environment or an earlier binding generation.
  if (env("REDIS_DRIVER")?.trim().toLowerCase() === "upstash") return getRedis();
  const url = env("REDIS_URL");
  if (!url) return null;
  if (env("STEWARD_RUNTIME") === "workers") return getRedis();
  // Standalone Bun auth consumers do not necessarily bootstrap API middleware.
  assertRedisUrlTls(url, {
    NODE_ENV: env("NODE_ENV"),
    STEWARD_ALLOW_INSECURE_REDIS: env("STEWARD_ALLOW_INSECURE_REDIS"),
  });
  if (native?.url !== url) {
    const client = new Redis(url, { maxRetriesPerRequest: 1, commandTimeout: 3000 });
    client.on("error", () => console.warn("[steward:auth] Redis revocation unavailable"));
    native?.client.disconnect();
    native = { url, client };
  }
  return native.client;
}

export class RedisRevocationStore implements RevocationStore {
  private readonly fallback = new InMemoryRevocationStore();
  private warnedMemoryFallback = false;
  constructor(private readonly resolve: () => Backend | null = configuredRedis) {}

  private getRedis(): Backend | null {
    let redis: Backend | null;
    try {
      redis = this.resolve();
    } catch (error) {
      throw new RevocationUnavailableError(error);
    }
    if (redis) return redis;
    if (revocationRequiresRedis()) throw new RevocationUnavailableError();
    if (!this.warnedMemoryFallback) {
      this.warnedMemoryFallback = true;
      console.warn(
        "[steward:auth] Token revocation uses per-process memory; revocations are not shared or persistent.",
      );
    }
    return null;
  }

  async revokeToken(jti: string, expiresAt: ExpiresAt): Promise<void> {
    const ms = ttlMs(expiresAt);
    if (ms <= 0) return;
    const redis = this.getRedis();
    if (!redis) return this.fallback.revokeToken(jti, expiresAt);
    try {
      if ((await redis.set(`revoked:${jti}`, "1", "PX", ms)) !== "OK")
        throw new Error("Redis write not acknowledged");
    } catch (error) {
      throw new RevocationUnavailableError(error);
    }
  }

  async isRevoked(jti: string): Promise<boolean> {
    const redis = this.getRedis();
    if (!redis) return this.fallback.isRevoked(jti);
    try {
      return (await redis.get(`revoked:${jti}`)) !== null;
    } catch (error) {
      throw new RevocationUnavailableError(error);
    }
  }

  async revokeAgentTokens(
    agentId: string,
    issuedBefore = Math.floor(Date.now() / 1000),
    expiresAt: ExpiresAt = Date.now() + DEFAULT_AGENT_REVOCATION_TTL_MS,
  ): Promise<number> {
    const ms = ttlMs(expiresAt);
    if (ms <= 0) return issuedBefore;
    const redis = this.getRedis();
    if (!redis) return this.fallback.revokeAgentTokens(agentId, issuedBefore, expiresAt);

    try {
      const markerKey = `revoked-agent:${agentId}:${issuedBefore}`;
      const latestKey = `revoked-agent:${agentId}:issued-before`;
      const effective = parseLine(
        await redis.eval(MONOTONIC_REVOCATION_SCRIPT, 2, markerKey, latestKey, issuedBefore, ms),
      );
      return effective;
    } catch (error) {
      throw new RevocationUnavailableError(error);
    }
  }

  async getAgentRevokedBefore(agentId: string): Promise<number | null> {
    const redis = this.getRedis();
    if (!redis) return this.fallback.getAgentRevokedBefore(agentId);
    try {
      const value = await redis.get(`revoked-agent:${agentId}:issued-before`);
      if (value === null) return null;
      return parseLine(value);
    } catch (error) {
      throw new RevocationUnavailableError(error);
    }
  }

  async revokeUserTokens(
    userId: string,
    issuedBefore = Math.floor(Date.now() / 1000),
    expiresAt: ExpiresAt = Date.now() + DEFAULT_AGENT_REVOCATION_TTL_MS,
  ): Promise<number> {
    const ms = ttlMs(expiresAt);
    if (ms <= 0) return issuedBefore;
    const redis = this.getRedis();
    if (!redis) return this.fallback.revokeUserTokens(userId, issuedBefore, expiresAt);

    try {
      const markerKey = `revoked-user:${userId}:${issuedBefore}`;
      const latestKey = `revoked-user:${userId}:issued-before`;
      const effective = parseLine(
        await redis.eval(MONOTONIC_REVOCATION_SCRIPT, 2, markerKey, latestKey, issuedBefore, ms),
      );
      return effective;
    } catch (error) {
      throw new RevocationUnavailableError(error);
    }
  }

  async getUserRevokedBefore(userId: string): Promise<number | null> {
    const redis = this.getRedis();
    if (!redis) return this.fallback.getUserRevokedBefore(userId);
    try {
      const value = await redis.get(`revoked-user:${userId}:issued-before`);
      if (value === null) return null;
      return parseLine(value);
    } catch (error) {
      throw new RevocationUnavailableError(error);
    }
  }
}

export const revocationStore: RevocationStore = new RedisRevocationStore();

export async function assertTokenNotRevoked(payload: {
  jti?: string;
  exp?: number;
  iat?: number;
  agentId?: unknown;
  userId?: unknown;
  scope?: unknown;
}): Promise<void> {
  if (payload.jti && (await revocationStore.isRevoked(payload.jti))) {
    throw new TokenRevokedError();
  }

  if (payload.scope === "agent" && typeof payload.agentId === "string" && payload.iat) {
    const issuedBefore = await revocationStore.getAgentRevokedBefore(payload.agentId);
    if (issuedBefore !== null && payload.iat <= issuedBefore) {
      throw new TokenRevokedError(
        "Agent tokens issued at or before the revocation line have been revoked",
      );
    }
  }

  if (typeof payload.userId === "string" && payload.iat) {
    const issuedBefore = await revocationStore.getUserRevokedBefore(payload.userId);
    if (issuedBefore !== null && payload.iat <= issuedBefore) {
      throw new TokenRevokedError(
        "User tokens issued at or before the revocation line have been revoked",
      );
    }
  }
}
