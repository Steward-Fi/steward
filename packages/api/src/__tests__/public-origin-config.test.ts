import { describe, expect, it } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import {
  assertPublicOriginConfig,
  isProductionPublicOriginRuntime,
  PublicOriginConfigError,
  publicOriginConfigProblems,
  resolveAppOrigin,
  resolveAppUrl,
  resolveEmailAuthRedirectBaseUrl,
  resolveEmailFrom,
  resolvePasskeyDefaults,
} from "../config/public-origin";

function envOf(values: Record<string, string | undefined>) {
  return (name: string) => values[name];
}

const PROD_OK = {
  NODE_ENV: "production",
  APP_URL: "https://wallet.example.com",
  PASSKEY_ORIGIN: "https://wallet.example.com",
  PASSKEY_RP_ID: "example.com",
  EMAIL_FROM: "Wallet <login@example.com>",
  RESEND_API_KEY: "re_test",
};

describe("public origin resolver: production fails closed", () => {
  it("treats NODE_ENV=production and Workers without explicit dev/test as production", () => {
    expect(isProductionPublicOriginRuntime(envOf({ NODE_ENV: "production" }))).toBe(true);
    expect(isProductionPublicOriginRuntime(envOf({ STEWARD_RUNTIME: "workers" }))).toBe(true);
    expect(
      isProductionPublicOriginRuntime(envOf({ STEWARD_RUNTIME: "workers", NODE_ENV: "test" })),
    ).toBe(false);
    expect(isProductionPublicOriginRuntime(envOf({ NODE_ENV: "development" }))).toBe(false);
    expect(isProductionPublicOriginRuntime(envOf({}))).toBe(false);
  });

  it("throws when APP_URL is missing", () => {
    expect(() => resolveAppUrl(envOf({ NODE_ENV: "production" }))).toThrow(PublicOriginConfigError);
    expect(() => resolveAppUrl(envOf({ NODE_ENV: "production", APP_URL: "  " }))).toThrow(
      "APP_URL is required in production",
    );
  });

  it("throws when APP_URL is not https (non-loopback) or not a URL", () => {
    expect(() =>
      resolveAppUrl(envOf({ NODE_ENV: "production", APP_URL: "http://wallet.example.com" })),
    ).toThrow("https");
    expect(() => resolveAppUrl(envOf({ NODE_ENV: "production", APP_URL: "wallet" }))).toThrow(
      "absolute",
    );
    expect(() =>
      resolveAppUrl(envOf({ NODE_ENV: "production", APP_URL: "https://u:p@wallet.example.com" })),
    ).toThrow("credentials");
    // Loopback http stays usable for local production-mode trial stacks.
    expect(
      resolveAppUrl(envOf({ NODE_ENV: "production", APP_URL: "http://localhost:3200/" })),
    ).toBe("http://localhost:3200");
  });

  it("throws when passkey origin or RP ID is missing", () => {
    expect(() =>
      resolvePasskeyDefaults(envOf({ NODE_ENV: "production", APP_URL: PROD_OK.APP_URL })),
    ).toThrow("PASSKEY_ORIGIN and PASSKEY_RP_ID are required in production");
    expect(() =>
      resolvePasskeyDefaults(
        envOf({ NODE_ENV: "production", PASSKEY_ORIGIN: "https://wallet.example.com" }),
      ),
    ).toThrow("PASSKEY_RP_ID is required in production");
  });

  it("throws when the RP ID is not a registrable suffix of the passkey origin host", () => {
    expect(() =>
      resolvePasskeyDefaults(envOf({ ...PROD_OK, PASSKEY_RP_ID: "other.example" })),
    ).toThrow("PASSKEY_RP_ID must equal the PASSKEY_ORIGIN host or a parent domain");
    expect(() => resolvePasskeyDefaults(envOf({ ...PROD_OK, PASSKEY_RP_ID: "ample.com" }))).toThrow(
      "parent domain",
    );
    expect(() => resolvePasskeyDefaults(envOf({ ...PROD_OK, PASSKEY_RP_ID: "com" }))).toThrow(
      "registrable",
    );
    expect(() =>
      resolvePasskeyDefaults(envOf({ ...PROD_OK, PASSKEY_RP_ID: "https://example.com" })),
    ).toThrow("bare domain");
    expect(() =>
      resolvePasskeyDefaults(
        envOf({ ...PROD_OK, PASSKEY_ORIGIN: "https://wallet.example.com/login" }),
      ),
    ).toThrow("bare origin");
  });

  it("accepts a matching or parent-domain RP ID", () => {
    expect(resolvePasskeyDefaults(envOf(PROD_OK))).toEqual({
      rpId: "example.com",
      origin: "https://wallet.example.com",
    });
    expect(
      resolvePasskeyDefaults(envOf({ ...PROD_OK, PASSKEY_RP_ID: "wallet.example.com" })).rpId,
    ).toBe("wallet.example.com");
  });

  it("requires EMAIL_FROM in production and rejects malformed senders", () => {
    expect(() => resolveEmailFrom(envOf({ NODE_ENV: "production" }))).toThrow(
      "EMAIL_FROM is required in production",
    );
    expect(() =>
      resolveEmailFrom(envOf({ NODE_ENV: "production", EMAIL_FROM: "login@a\r\nBcc: x@y" })),
    ).toThrow("single address");
    expect(resolveEmailFrom(envOf(PROD_OK))).toBe("Wallet <login@example.com>");
  });

  it("refuses to start with a missing or inconsistent production config", () => {
    expect(() => assertPublicOriginConfig(envOf({ NODE_ENV: "production" }))).toThrow(
      "Refusing to start",
    );
    expect(() => assertPublicOriginConfig(envOf({ ...PROD_OK, EMAIL_FROM: undefined }))).toThrow(
      "EMAIL_FROM",
    );
    // No mail provider configured: EMAIL_FROM is not required to boot.
    expect(() =>
      assertPublicOriginConfig(envOf({ ...PROD_OK, EMAIL_FROM: undefined, RESEND_API_KEY: "" })),
    ).not.toThrow();
    expect(publicOriginConfigProblems(envOf(PROD_OK))).toEqual([]);
    expect(() => assertPublicOriginConfig(envOf(PROD_OK))).not.toThrow();
  });
});

describe("public origin resolver: development derives loopback defaults", () => {
  it("uses http://localhost:<PORT> and login@localhost with zero config", () => {
    const dev = envOf({ NODE_ENV: "development" });
    expect(resolveAppUrl(dev)).toBe("http://localhost:3200");
    expect(resolveAppOrigin(dev)).toBe("http://localhost:3200");
    expect(resolvePasskeyDefaults(dev)).toEqual({
      rpId: "localhost",
      origin: "http://localhost:3200",
    });
    expect(resolveEmailFrom(dev)).toBe("login@localhost");
    expect(resolveEmailAuthRedirectBaseUrl(dev)).toBe("http://localhost:3200");
    expect(publicOriginConfigProblems(dev)).toEqual([]);
  });

  it("honours PORT and an unset NODE_ENV (embedded start:local)", () => {
    const embedded = envOf({ PORT: "4100", STEWARD_EMBEDDED: "true" });
    expect(resolveAppUrl(embedded)).toBe("http://localhost:4100");
    expect(resolvePasskeyDefaults(embedded).origin).toBe("http://localhost:4100");
    expect(() => assertPublicOriginConfig(embedded)).not.toThrow();
  });

  it("derives passkey defaults from an explicit APP_URL", () => {
    const env = envOf({ NODE_ENV: "development", APP_URL: "https://dev.example.com/steward/" });
    expect(resolveAppUrl(env)).toBe("https://dev.example.com/steward");
    expect(resolvePasskeyDefaults(env)).toEqual({
      rpId: "dev.example.com",
      origin: "https://dev.example.com",
    });
  });

  it("still rejects explicitly invalid values", () => {
    expect(publicOriginConfigProblems(envOf({ APP_URL: "not a url" }))).toContain(
      "APP_URL must be an absolute http(s) URL",
    );
    expect(() =>
      resolvePasskeyDefaults(
        envOf({ PASSKEY_ORIGIN: "http://localhost:3200", PASSKEY_RP_ID: "example.com" }),
      ),
    ).toThrow("parent domain");
  });
});

describe("email-auth redirect base never leaves the configured origin by default", () => {
  it("defaults to the APP_URL origin in production", () => {
    expect(
      resolveEmailAuthRedirectBaseUrl(envOf({ ...PROD_OK, APP_URL: "https://a.example/x/" })),
    ).toBe("https://a.example");
  });

  it("fails closed in production when neither it nor APP_URL is set", () => {
    expect(() => resolveEmailAuthRedirectBaseUrl(envOf({ NODE_ENV: "production" }))).toThrow(
      "APP_URL is required",
    );
  });

  it("uses an explicit operator value, validated as a bare origin", () => {
    expect(
      resolveEmailAuthRedirectBaseUrl(
        envOf({ ...PROD_OK, EMAIL_AUTH_REDIRECT_BASE_URL: "https://app.example.com/" }),
      ),
    ).toBe("https://app.example.com");
    expect(() =>
      resolveEmailAuthRedirectBaseUrl(
        envOf({ ...PROD_OK, EMAIL_AUTH_REDIRECT_BASE_URL: "http://app.example.com" }),
      ),
    ).toThrow("https");
    expect(() =>
      resolveEmailAuthRedirectBaseUrl(
        envOf({ ...PROD_OK, EMAIL_AUTH_REDIRECT_BASE_URL: "https://app.example.com/login" }),
      ),
    ).toThrow("bare origin");
  });

  it("is always the deployment's own origin when unset, in any environment", () => {
    for (const env of [
      { NODE_ENV: "development" },
      { NODE_ENV: "test", APP_URL: "https://self.example" },
      { ...PROD_OK },
    ]) {
      const reader = envOf(env);
      expect(resolveEmailAuthRedirectBaseUrl(reader)).toBe(resolveAppOrigin(reader));
    }
  });
});

describe("no hosted-domain fallbacks in server source", () => {
  const srcRoot = join(import.meta.dir, "..");
  const packagesRoot = join(import.meta.dir, "..", "..", "..");

  function sourceFiles(directory: string): string[] {
    return readdirSync(directory).flatMap((entry) => {
      if (entry === "__tests__" || entry === "node_modules" || entry === "generated") return [];
      const path = join(directory, entry);
      if (statSync(path).isDirectory()) return sourceFiles(path);
      return /\.tsx?$/.test(entry) && !/\.test\.tsx?$/.test(entry) ? [path] : [];
    });
  }

  it("never mentions elizacloud in non-test server source", () => {
    const roots = [srcRoot, join(packagesRoot, "auth", "src"), join(packagesRoot, "shared", "src")];
    const hits = roots
      .flatMap(sourceFiles)
      .filter((path) => /elizacloud/i.test(readFileSync(path, "utf8")))
      .map((path) => relative(packagesRoot, path));
    expect(hits).toEqual([]);
  });

  it("never uses steward.fi as a string literal in non-test server source", () => {
    const literal = /["'`](?:[a-z]+:\/\/)?(?:[\w-]+\.)*steward\.fi\b|@steward\.fi\b/;
    const roots = [srcRoot, join(packagesRoot, "auth", "src")];
    const hits = roots
      .flatMap(sourceFiles)
      .filter((path) => literal.test(readFileSync(path, "utf8")))
      .map((path) => relative(packagesRoot, path));
    expect(hits).toEqual([]);
  });
});
