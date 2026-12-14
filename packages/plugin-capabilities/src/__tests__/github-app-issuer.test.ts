import { describe, expect, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import { GitHubAppInstallationTokenIssuer } from "../github-app-issuer";

const privateKeyPem = generateKeyPairSync("rsa", { modulusLength: 2048 })
  .privateKey.export({ format: "pem", type: "pkcs8" })
  .toString();

const request = {
  appId: "123",
  installationId: "456",
  privateKeyPem,
  resource: { repositories: ["steward"], permissions: { contents: "read" as const } },
};

function mockFetch(
  handler: (...args: Parameters<typeof fetch>) => Promise<Response>,
): typeof fetch {
  return Object.assign(handler, { preconnect() {} });
}

async function issueRejection(issuer: GitHubAppInstallationTokenIssuer): Promise<Error> {
  const outcome: unknown = await issuer.issue(request).then(
    () => null,
    (caught: unknown) => caught,
  );
  if (!(outcome instanceof Error)) throw new Error("expected issue() to reject with an Error");
  return outcome;
}

describe("GitHub App upstream issuer transport", () => {
  test("rejects invalid or effectively unbounded request deadlines", () => {
    for (const timeout of [0, 9, 1.5, 60_001, Number.POSITIVE_INFINITY]) {
      expect(() => new GitHubAppInstallationTokenIssuer(fetch, timeout)).toThrow(
        "requestTimeoutMs must be an integer from 10 to 60000",
      );
    }
  });

  test("bounds declared and streamed token responses before JSON parsing", async () => {
    for (const response of [
      new Response("{}", { headers: { "content-length": "1048577" } }),
      new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(new Uint8Array(1024 * 1024));
            controller.enqueue(new Uint8Array([1]));
            controller.close();
          },
        }),
      ),
    ]) {
      const issuer = new GitHubAppInstallationTokenIssuer(mockFetch(async () => response));
      await expect(issuer.issue(request)).rejects.toThrow("exceeded maximum size");
    }
  });

  test("applies deadlines without exposing upstream response bodies", async () => {
    let signal: AbortSignal | undefined;
    let redirect: RequestRedirect | undefined;
    const canary = "upstream-secret-canary";
    const issuer = new GitHubAppInstallationTokenIssuer((async (_url, init) => {
      signal = init?.signal as AbortSignal;
      redirect = init?.redirect;
      return new Response(canary, { status: 502 });
    }) as typeof fetch);
    await expect(issuer.issue(request)).rejects.not.toThrow(canary);
    expect(signal).toBeInstanceOf(AbortSignal);
    expect(redirect).toBe("error");
  });

  test("bounds stalled response headers even when injected fetch ignores abort", async () => {
    let signal: AbortSignal | undefined;
    const issuer = new GitHubAppInstallationTokenIssuer(
      ((_url, init) => {
        signal = init?.signal as AbortSignal;
        return new Promise<Response>(() => {});
      }) as typeof fetch,
      25,
    );

    const startedAt = Date.now();
    await expect(issuer.issue(request)).rejects.toThrow("GitHub request timed out");
    expect(Date.now() - startedAt).toBeLessThan(1_000);
    expect(signal?.aborted).toBe(true);
  });

  test("normalizes fetch abort diagnostics after the issuer deadline", async () => {
    const issuer = new GitHubAppInstallationTokenIssuer(
      ((_url, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener(
            "abort",
            () => reject(new Error("secret provider cancellation diagnostic")),
            { once: true },
          );
        })) as typeof fetch,
      25,
    );

    const error = await issueRejection(issuer);
    expect(error.message).toBe("GitHub request timed out");
    expect(error.message).not.toContain("secret provider cancellation diagnostic");
  });

  test("uses the remaining lifecycle budget instead of restarting its full timeout", async () => {
    let calls = 0;
    const issuer = new GitHubAppInstallationTokenIssuer(
      ((_url, init) => {
        calls += 1;
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener(
            "abort",
            () => reject(new DOMException("aborted", "AbortError")),
            { once: true },
          );
        });
      }) as typeof fetch,
      5_000,
    );
    const startedAt = Date.now();
    await expect(issuer.issue(request, { deadlineAt: Date.now() + 30 })).rejects.toThrow(
      "GitHub request timed out",
    );
    expect(Date.now() - startedAt).toBeLessThan(1_000);
    await expect(issuer.revoke("token", { deadlineAt: Date.now() - 1 })).rejects.toThrow(
      "GitHub request timed out",
    );
    expect(calls).toBe(1);
  });

  test("bounds stalled response bodies and contains hostile cancel rejection", async () => {
    let cancelCalled = false;
    const issuer = new GitHubAppInstallationTokenIssuer(
      mockFetch(
        async () =>
          new Response(
            new ReadableStream<Uint8Array>({
              start(controller) {
                controller.enqueue(new TextEncoder().encode('{"token":"secret-canary",'));
              },
              cancel() {
                cancelCalled = true;
                return Promise.reject(new Error("secret cancel diagnostic"));
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
      ),
      25,
    );

    const error = await issueRejection(issuer);
    expect(error.message).toBe("GitHub request timed out");
    expect(error.message).not.toContain("secret-canary");
    expect(error.message).not.toContain("secret cancel diagnostic");
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(cancelCalled).toBe(true);
  });

  test("sends GitHub's official installation-token request shape without a fictitious ttl", async () => {
    let requestBody: Record<string, unknown> | undefined;
    const expiresAt = new Date(Date.now() + 60 * 60_000).toISOString();
    const issuer = new GitHubAppInstallationTokenIssuer((async (_url, init) => {
      requestBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return Response.json({ token: "ghs_test", expires_at: expiresAt });
    }) as typeof fetch);

    const issued = await issuer.issue(request);
    expect(requestBody).toEqual({
      repositories: ["steward"],
      permissions: { contents: "read" },
    });
    expect(requestBody).not.toHaveProperty("ttlSeconds");
    expect(issued).toEqual({ token: "ghs_test", expiresAt: new Date(expiresAt) });
  });

  test("accepts only success or invalid-token proof when revoking", async () => {
    for (const status of [204, 401]) {
      const issuer = new GitHubAppInstallationTokenIssuer(
        mockFetch(async () => new Response(null, { status })),
      );
      await expect(issuer.revoke("installation-token")).resolves.toBeUndefined();
    }
    const issuer = new GitHubAppInstallationTokenIssuer(
      mockFetch(async () => new Response(null, { status: 404 })),
    );
    await expect(issuer.revoke("installation-token")).rejects.toThrow("revocation failed (404)");
  });
});
