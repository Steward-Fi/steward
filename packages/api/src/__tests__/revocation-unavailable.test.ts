import { expect, test } from "bun:test";
import { createServer } from "node:net";
import { signAccessToken } from "@stwd/auth";
import { withRuntimeEnvironment } from "@stwd/shared/runtime-env";
import { createApp } from "../app";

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
