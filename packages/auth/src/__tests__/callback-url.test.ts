import { describe, expect, it } from "bun:test";
import {
  canonicalEmailCallbackOrigin,
  EmailCallbackUrlError,
  emailCallbackConfigError,
  resolveEmailCallbackUrl,
} from "../callback-url";
import { EmailAuth } from "../email";
import { EmailDeliveryNotConfiguredError } from "../email-provider";

describe("email callback URL validation", () => {
  it("canonicalizes exact https origins", () => {
    expect(canonicalEmailCallbackOrigin("https://app.example.test")).toBe(
      "https://app.example.test",
    );
    expect(canonicalEmailCallbackOrigin("https://app.example.test/")).toBe(
      "https://app.example.test",
    );
    expect(canonicalEmailCallbackOrigin("https://app.example.test:8443")).toBe(
      "https://app.example.test:8443",
    );
  });

  it("only accepts http when explicitly allowed", () => {
    expect(() => canonicalEmailCallbackOrigin("http://app.example.test")).toThrow(
      EmailCallbackUrlError,
    );
    expect(canonicalEmailCallbackOrigin("http://localhost:3200", { allowHttp: true })).toBe(
      "http://localhost:3200",
    );
  });

  for (const base of [
    "https://app.example.test/path",
    "https://user@app.example.test",
    "https://app.example.test?x=1",
    "https://app.example.test#x",
    "ftp://app.example.test",
    "//app.example.test",
  ]) {
    it(`rejects base ${base}`, () => {
      expect(emailCallbackConfigError(base, undefined)).not.toBeNull();
    });
  }

  for (const path of [
    "//alt.example.test",
    "/\\alt.example.test",
    "/%2f%2falt.example.test",
    "/%5C",
    "/a/../b",
    "/a/%2e%2e/b",
    "/a/./b",
    "/a?b",
    "/a#b",
    "/a b",
    "/%00",
    "/%G0",
  ]) {
    it(`rejects path ${JSON.stringify(path)}`, () => {
      expect(emailCallbackConfigError("https://app.example.test", path)).not.toBeNull();
    });
  }

  it("resolves canonical callbacks on the configured origin", () => {
    const url = resolveEmailCallbackUrl("https://app.example.test/", "/auth/callback/email");
    expect(url.toString()).toBe("https://app.example.test/auth/callback/email");
  });
});

describe("EmailAuth refuses link emails for a non-canonical callback", () => {
  function emailAuth(
    callbackPath: string,
    requireHttpsCallbackOrigin = true,
    baseUrl = "https://app.example.test",
  ) {
    const sent: string[] = [];
    const auth = new EmailAuth({
      from: "login@app.example.test",
      baseUrl,
      callbackPath,
      requireHttpsCallbackOrigin,
      provider: {
        send: async (_to: string, _subject: string, text: string) => {
          sent.push(text);
          return { provider: "test" };
        },
      },
    });
    return { auth, sent };
  }

  it("throws before sending a magic link", async () => {
    const { auth, sent } = emailAuth("/\\alt.example.test/cb");
    await expect(auth.sendMagicLink("user@app.example.test")).rejects.toBeInstanceOf(
      EmailDeliveryNotConfiguredError,
    );
    expect(sent).toHaveLength(0);
    auth.destroy();
  });

  it("throws before sending an invitation with a bad accept path", async () => {
    const { auth, sent } = emailAuth("/auth/callback/email");
    await expect(
      auth.sendTenantInvitation("user@app.example.test", {
        tenantId: "t1",
        token: "tok",
        expiresAt: new Date(Date.now() + 60_000),
        acceptPath: "//alt.example.test/accept",
      }),
    ).rejects.toBeInstanceOf(EmailDeliveryNotConfiguredError);
    expect(sent).toHaveLength(0);
    auth.destroy();
  });

  it("requires https for tenant-held origins but allows operator http", async () => {
    const tenant = emailAuth("/auth/callback/email", true, "http://app.example.test");
    await expect(tenant.auth.sendMagicLink("user@app.example.test")).rejects.toBeInstanceOf(
      EmailDeliveryNotConfiguredError,
    );
    tenant.auth.destroy();

    const operator = emailAuth("/auth/callback/email", false, "http://localhost:3200");
    await operator.auth.sendMagicLink("user@app.example.test");
    expect(operator.sent[0]).toContain("http://localhost:3200/auth/callback/email?");
    operator.auth.destroy();
  });
});
