import { afterAll, describe, expect, it } from "bun:test";
import { withRuntimeEnvironment } from "@stwd/shared/runtime-env";

// Fresh module state: initAuthStores() is never called in this file, so every
// store getter is on its lazy path.
process.env.STEWARD_PGLITE_MEMORY = "true";
process.env.STEWARD_MASTER_PASSWORD ??= "auth-store-lazy-fallback-master-password";
process.env.STEWARD_JWT_SECRET ??= "auth-store-lazy-fallback-jwt-secret-with-entropy";

const auth = await import("../routes/auth");

const ORIGINAL_ALLOW = process.env.STEWARD_ALLOW_MEMORY_AUTH_STORES;
afterAll(() => {
  if (ORIGINAL_ALLOW === undefined) delete process.env.STEWARD_ALLOW_MEMORY_AUTH_STORES;
  else process.env.STEWARD_ALLOW_MEMORY_AUTH_STORES = ORIGINAL_ALLOW;
});

const getters: Array<[string, () => unknown]> = [
  ["mfa", () => auth._getAuthMfaBackendForTests()],
  ["importSession", () => auth.getImportSessionBackend()],
  ["challenge", () => auth.getAuthChallengeStore()],
];

describe("auth store lazy fallback before initAuthStores()", () => {
  for (const [name, get] of getters) {
    it(`refuses a process-local ${name} store in production`, () => {
      expect(() => withRuntimeEnvironment({ NODE_ENV: "production" }, () => get())).toThrow(
        "Durable auth storage is required",
      );
    });

    it(`refuses a process-local ${name} store on Workers`, () => {
      expect(() => withRuntimeEnvironment({ STEWARD_RUNTIME: "workers" }, () => get())).toThrow(
        "Durable auth storage is required",
      );
    });
  }

  it("allows the explicit single-instance acknowledgement in production", () => {
    expect(() =>
      withRuntimeEnvironment(
        { NODE_ENV: "production", STEWARD_ALLOW_MEMORY_AUTH_STORES: "true" },
        () => auth.getImportSessionBackend(),
      ),
    ).not.toThrow();
  });

  it("keeps the in-memory fallback outside production", () => {
    for (const [, get] of getters) {
      expect(() => withRuntimeEnvironment({ NODE_ENV: "test" }, () => get())).not.toThrow();
    }
    // Once created, the memory store is reused; a later production read must
    // still refuse it rather than serve the cached process-local store.
    expect(() =>
      withRuntimeEnvironment({ NODE_ENV: "production" }, () => auth._getAuthMfaBackendForTests()),
    ).toThrow("Durable auth storage is required");
  });

  it("reports memory sources before init so /ready fails closed in production", () => {
    expect(auth.getAuthStoreSources()).toEqual({
      challenge: "memory",
      token: "memory",
      siweNonce: "memory",
      mfa: "memory",
      importSession: "memory",
    });
  });
});
