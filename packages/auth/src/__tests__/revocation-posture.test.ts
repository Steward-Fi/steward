import { expect, test } from "bun:test";
import { withRuntimeEnvironment } from "@stwd/shared/runtime-env";
import {
  assertRevocationReady,
  RedisRevocationStore,
  RevocationUnavailableError,
} from "../revocation";

const embedded = { STEWARD_EMBEDDED: "true", STEWARD_DB_MODE: "pglite" };
for (const env of [
  {},
  { NODE_ENV: "staging" },
  { NODE_ENV: "production" },
  { ...embedded, NODE_ENV: "production" },
  { STEWARD_DB_MODE: "pglite" },
  { STEWARD_RUNTIME: "workers", NODE_ENV: "test" },
]) {
  test(`missing Redis is fatal: ${JSON.stringify(env)}`, () =>
    withRuntimeEnvironment(env, async () => {
      expect(() => assertRevocationReady(false)).toThrow(
        "Token revocation requires reachable Redis",
      );
      assertRevocationReady(true);
      const store = new RedisRevocationStore();
      await expect(store.isRevoked("j")).rejects.toBeInstanceOf(RevocationUnavailableError);
      await expect(store.revokeToken("j", Date.now() + 60000)).rejects.toBeInstanceOf(
        RevocationUnavailableError,
      );
    }));
}
for (const env of [{ NODE_ENV: "development" }, { NODE_ENV: "test" }, embedded]) {
  test(`local memory is process scoped: ${JSON.stringify(env)}`, () =>
    withRuntimeEnvironment(env, async () => {
      assertRevocationReady(false);
      const store = new RedisRevocationStore();
      await store.revokeToken("j", Date.now() + 60000);
      expect(await store.isRevoked("j")).toBe(true);
      expect(await new RedisRevocationStore().isRevoked("j")).toBe(false);
    }));
}

test("transport failures, invalid cutoffs and missing acknowledgments fail closed", async () => {
  const fail = async () => {
    throw new Error("offline");
  };
  for (const store of [
    new RedisRevocationStore(() => ({ get: fail, set: fail, eval: fail })),
    new RedisRevocationStore(() => ({
      get: async () => "garbage",
      set: async () => null,
      eval: async () => null,
    })),
  ]) {
    await expect(store.revokeToken("j", Date.now() + 60000)).rejects.toBeInstanceOf(
      RevocationUnavailableError,
    );
    await expect(store.revokeAgentTokens("a")).rejects.toBeInstanceOf(RevocationUnavailableError);
    await expect(store.revokeUserTokens("u")).rejects.toBeInstanceOf(RevocationUnavailableError);
    await expect(store.getUserRevokedBefore("u")).rejects.toBeInstanceOf(
      RevocationUnavailableError,
    );
    await expect(store.getAgentRevokedBefore("a")).rejects.toBeInstanceOf(
      RevocationUnavailableError,
    );
  }
  await expect(
    new RedisRevocationStore(() => ({ get: fail, set: fail, eval: fail })).isRevoked("j"),
  ).rejects.toBeInstanceOf(RevocationUnavailableError);
});
