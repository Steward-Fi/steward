import { afterEach, describe, expect, test } from "bun:test";
import { createServer, type Server } from "node:http";
import { POST } from "@/app/api/auth/refresh/route";
import { AUTH_PROXY_HEADER } from "@/lib/auth-proxy";

type MockResponse = { status: number; body: Record<string, unknown> };

let activeServer: Server | null = null;
const originalApiUrl = process.env.NEXT_PUBLIC_STEWARD_API_URL;

async function withMockApi(response: MockResponse): Promise<string> {
  const server = createServer((_req, res) => {
    res.writeHead(response.status, { "Content-Type": "application/json" });
    res.end(JSON.stringify(response.body));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  activeServer = server;
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  const url = `http://127.0.0.1:${port}`;
  process.env.NEXT_PUBLIC_STEWARD_API_URL = url;
  return url;
}

function makeRefreshRequest(body: Record<string, unknown>): Request {
  return new Request("https://app.example.test/api/auth/refresh", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      [AUTH_PROXY_HEADER]: "1",
      cookie: "__Host-steward_rt=valid-source-refresh-token",
    },
    body: JSON.stringify(body),
  });
}

afterEach(async () => {
  if (originalApiUrl === undefined) delete process.env.NEXT_PUBLIC_STEWARD_API_URL;
  else process.env.NEXT_PUBLIC_STEWARD_API_URL = originalApiUrl;
  if (activeServer) {
    const s = activeServer;
    activeServer = null;
    await new Promise<void>((resolve) => s.close(() => resolve()));
  }
});

describe("POST /api/auth/refresh proxy cookie handling", () => {
  for (const code of ["step_up_required", "login_method_not_allowed", "not_member"] as const) {
    test(`keeps refresh cookie intact on recoverable tenant-switch 403 (${code})`, async () => {
      await withMockApi({
        status: 403,
        body: {
          ok: false,
          code,
          error: "raw upstream message valid-source-refresh-token",
        },
      });

      const res = await POST(makeRefreshRequest({ tenantId: "tenant-target" }));
      expect(res.status).toBe(403);
      expect(res.headers.get("set-cookie")).toBeNull();
      const json = (await res.json()) as Record<string, unknown>;
      expect(json).toEqual({
        ok: false,
        error: "Tenant switch refused",
        code,
      });
    });
  }

  test("expires refresh cookie on non-recoverable 403 (deactivated or unknown code)", async () => {
    await withMockApi({
      status: 403,
      body: { ok: false, error: "User is deactivated" },
    });

    const res = await POST(makeRefreshRequest({ tenantId: "tenant-target" }));
    expect(res.status).toBe(403);
    expect(res.headers.get("set-cookie")).toContain("Max-Age=0");
    expect(await res.json()).toEqual({ ok: false, error: "Refresh session rejected" });
  });

  test("expires refresh cookie on same-tenant 403 and on 401", async () => {
    await withMockApi({
      status: 403,
      body: { ok: false, code: "not_member", error: "Not a member of this tenant" },
    });
    const sameTenant = await POST(makeRefreshRequest({}));
    expect(sameTenant.status).toBe(403);
    expect(sameTenant.headers.get("set-cookie")).toContain("Max-Age=0");

    if (activeServer) {
      const s = activeServer;
      activeServer = null;
      await new Promise<void>((resolve) => s.close(() => resolve()));
    }

    await withMockApi({
      status: 401,
      body: { ok: false, error: "Invalid or expired refresh token" },
    });
    const dead = await POST(makeRefreshRequest({ tenantId: "tenant-target" }));
    expect(dead.status).toBe(401);
    expect(dead.headers.get("set-cookie")).toContain("Max-Age=0");
  });
});
