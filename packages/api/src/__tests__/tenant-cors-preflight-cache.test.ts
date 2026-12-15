import { beforeEach, expect, mock, test } from "bun:test";
import { runtimeEnvironmentIdentity, withRuntimeEnvironment } from "@stwd/shared/runtime-env";
import { Hono } from "hono";

const tenant = "personal-00000000-0000-4000-8000-000000000001";
const valid = "https://valid.example";
const revoked = "https://revoked.example";
const production = { NODE_ENV: "production" };
const worker = {
  ...production,
  STEWARD_RUNTIME: "workers",
  DATABASE_DRIVER: "neon-websocket",
  DATABASE_URL: "postgres://example/db",
  STEWARD_APP_DATABASE_ROLE: "app",
  STEWARD_PLATFORM_DATABASE_URL: "postgres://example/platform",
  STEWARD_PLATFORM_DATABASE_ROLE: "platform",
};
let reads = 0;
let read: () => Promise<Set<string>>;
mock.module("@stwd/db", () => ({
  getDatabaseIdentity: runtimeEnvironmentIdentity,
  hasPGLiteOverride: () => false,
  getDb: () => {
    throw new Error("unexpected unscoped read");
  },
  tenantAppClients: {},
  tenantConfigs: {},
}));
mock.module("../services/tenant-job", () => ({
  internalJobTenantIds: async () => ["system", "platform", tenant],
  runInternalJobForTenant: async (id: string) => {
    expect(id).toBe(tenant);
    reads++;
    return read();
  },
}));
const { invalidateTenantCorsCache, tenantCors } = await import("../middleware/tenant-cors");
const app = new Hono();
app.use("*", tenantCors);
const request = (origin = valid) =>
  app.request("/", { method: "OPTIONS", headers: { Origin: origin, "X-Steward-Tenant": tenant } });
beforeEach(() => {
  invalidateTenantCorsCache(tenant);
  reads = 0;
  read = async () => new Set([valid]);
});

test("coalesced readers retry once after invalidation without accepting a revoked origin", async () => {
  const started = Promise.withResolvers<void>();
  const old = Promise.withResolvers<Set<string>>();
  read = async () => {
    if (reads > 1) return new Set([valid]);
    started.resolve();
    return old.promise;
  };
  await withRuntimeEnvironment(production, async () => {
    const responses = Promise.all([request(), request(revoked)]);
    await started.promise;
    invalidateTenantCorsCache(tenant);
    old.resolve(new Set([valid, revoked]));
    const [allowed, denied] = await responses;
    expect(allowed.status).toBe(204);
    expect(denied.status).toBe(403);
    expect(denied.headers.get("access-control-allow-origin")).toBeNull();
    expect(reads).toBe(2);
  });
});

test("two consecutive invalidations fail closed", async () => {
  read = async () => {
    invalidateTenantCorsCache(tenant);
    return new Set([valid]);
  };
  expect((await withRuntimeEnvironment(production, () => request())).status).toBe(403);
  expect(reads).toBe(2);
});

test("Worker handles share only completed snapshots for matching authorities", async () => {
  const fetch = (env = worker) => withRuntimeEnvironment(env, () => request());
  const first = Promise.withResolvers<Set<string>>();
  const started = Promise.withResolvers<void>();
  read = async () => {
    if (reads > 1) return new Set([valid]);
    started.resolve();
    return first.promise;
  };
  const slow = fetch();
  await started.promise;
  expect((await fetch()).status).toBe(204);
  first.resolve(new Set());
  expect((await slow).status).toBe(204);
  expect((await fetch()).status).toBe(204);
  expect(reads).toBe(2);
  read = async () => new Set();
  expect((await fetch({ ...worker, DATABASE_URL: "postgres://example/other" })).status).toBe(403);
  expect((await fetch({ ...worker, STEWARD_PLATFORM_DATABASE_ROLE: "other" })).status).toBe(403);
  expect((await fetch()).status).toBe(204);
  invalidateTenantCorsCache(tenant);
  expect((await fetch()).status).toBe(403);
  expect(reads).toBe(5);
});

test("embedded handles never share snapshots, even with Worker bindings", async () => {
  const env = { ...worker, STEWARD_PGLITE_MEMORY: "true" };
  expect((await withRuntimeEnvironment(env, () => request())).status).toBe(204);
  read = async () => new Set();
  expect((await withRuntimeEnvironment(env, () => request())).status).toBe(403);
  expect(reads).toBe(2);
});
