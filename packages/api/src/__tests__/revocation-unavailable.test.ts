import { expect, test } from "bun:test";
import { createServer } from "node:net";
import { signAccessToken } from "@stwd/auth";
import { withRuntimeEnvironment } from "@stwd/shared/runtime-env";
import { createApp, app as mountedApp } from "../app";

test("a signed session cannot reach tenant or user handlers without its Redis authority", async () => {
  const app = createApp();
  let reached = false;
  const token = await signAccessToken({
    tenantId: "default",
    address: "0x1234",
    userId: crypto.randomUUID(),
  });
  for (const path of ["/agents", "/user/me", "/dashboard/probe"]) {
    app.get(path, (c) => {
      reached = true;
      return c.text("unexpected");
    });
  }
  // An uninitialized Upstash binding is unavailable, even with an ambient
  // working REDIS_URL. Keep the independent global limiter in local test mode.
  await withRuntimeEnvironment({ NODE_ENV: "test", REDIS_DRIVER: "upstash" }, async () => {
    for (const path of ["/agents", "/user/me", "/dashboard/probe"]) {
      const response = await app.request(path, { headers: { authorization: `Bearer ${token}` } });
      expect(response.status).toBe(503);
      expect((await response.json()) as unknown).toEqual({
        ok: false,
        code: "REVOCATION_UNAVAILABLE",
        error: "Token revocation is temporarily unavailable",
      });
    }
  });
  // A failed TCP connection must produce the same response, not a 401.
  const listener = createServer((socket) => socket.destroy());
  await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", resolve));
  try {
    const address = listener.address();
    if (!address || typeof address === "string") throw new Error("Expected local TCP listener");
    const REDIS_URL = `redis://127.0.0.1:${address.port}`;
    await withRuntimeEnvironment({ NODE_ENV: "test", REDIS_URL }, async () => {
      const response = await app.request("/agents", {
        headers: { authorization: `Bearer ${token}` },
      });
      expect(response.status).toBe(503);
      expect(await response.json()).toMatchObject({ code: "REVOCATION_UNAVAILABLE" });
    });
  } finally {
    listener.close();
  }
  expect(reached).toBe(false);
});

// Both routes below catch verifier errors locally (logout stays idempotent,
// /auth/session answers `authenticated: false`), so each relies on its own
// RevocationUnavailableError rethrow to reach the shared 503 mapping. They use
// the fully mounted app: createApp() alone installs no routes.
const outage = { NODE_ENV: "test", REDIS_DRIVER: "upstash" };
// An empty tenantId makes logout skip its pre-revocation audit write and go
// straight to revokeToken, so the outage is the only thing that can fail it.
const tenantlessToken = () => signAccessToken({ address: "0x1234", tenantId: "" });

test("logout reports a revocation outage instead of a successful logout", async () => {
  const token = await tenantlessToken();
  await withRuntimeEnvironment(outage, async () => {
    const response = await mountedApp.request("/auth/logout", {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: "{}",
    });
    expect(response.headers.has("set-cookie")).toBe(false);
    expect(response.status).toBe(503);
    expect((await response.json()) as unknown).toEqual({
      ok: false,
      code: "REVOCATION_UNAVAILABLE",
      error: "Token revocation is temporarily unavailable",
    });
  });
});

test("session probe reports a revocation outage instead of signed out", async () => {
  const token = await tenantlessToken();
  await withRuntimeEnvironment(outage, async () => {
    const response = await mountedApp.request("/auth/session", {
      headers: { authorization: `Bearer ${token}` },
    });
    expect(response.status).toBe(503);
    const body = (await response.json()) as Record<string, unknown>;
    expect(body).toMatchObject({ ok: false, code: "REVOCATION_UNAVAILABLE" });
    expect(body).not.toHaveProperty("authenticated");
  });
});
