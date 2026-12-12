import { describe, expect, it } from "bun:test";
import {
  directLoginMethodDisabled,
  evaluateTenantSwitchLoginPolicy,
  providerLoginMethodDisabled,
  resolveSessionLoginMethod,
} from "../tenant-switch";

const PROTOTYPE_NAMES = [
  "constructor",
  "toString",
  "valueOf",
  "hasOwnProperty",
  "__proto__",
  "isPrototypeOf",
];

describe("resolveSessionLoginMethod", () => {
  it("resolves recognized first-factor methods and SAML", () => {
    expect(resolveSessionLoginMethod("email")).toBe("email");
    expect(resolveSessionLoginMethod("oauth")).toBe("oauth");
    expect(resolveSessionLoginMethod("oidc")).toBe("oidc");
    expect(resolveSessionLoginMethod("saml")).toBe("saml");
  });

  it("fails closed on missing, empty, non-string, unknown and prototype-inherited names", () => {
    for (const value of [undefined, null, "", 0, true, {}, "guest", "totp", "EMAIL", " email"]) {
      expect(resolveSessionLoginMethod(value)).toBeUndefined();
    }
    for (const name of PROTOTYPE_NAMES) expect(resolveSessionLoginMethod(name)).toBeUndefined();
  });
});

describe("evaluateTenantSwitchLoginPolicy", () => {
  it("rejects absent or unverifiable provenance even when the destination allows email", () => {
    for (const authMethod of [undefined, "", "guest", ...PROTOTYPE_NAMES]) {
      const claims: Record<string, unknown> = authMethod === undefined ? {} : { authMethod };
      for (const loginMethods of [undefined, {}, { email: true }]) {
        expect(evaluateTenantSwitchLoginPolicy(claims, loginMethods)).toMatchObject({
          ok: false,
          reason: "provenance_unverified",
        });
      }
    }
  });

  it("does not read authMethod through the claims prototype", () => {
    const claims = Object.create({ authMethod: "email" }) as Record<string, unknown>;
    expect(evaluateTenantSwitchLoginPolicy(claims, { email: true })).toMatchObject({
      ok: false,
      reason: "provenance_unverified",
    });
  });

  it("admits an enabled direct method and denies a disabled one", () => {
    expect(evaluateTenantSwitchLoginPolicy({ authMethod: "email" }, undefined)).toEqual({
      ok: true,
      method: "email",
    });
    expect(evaluateTenantSwitchLoginPolicy({ authMethod: "email" }, { email: true })).toEqual({
      ok: true,
      method: "email",
    });
    expect(
      evaluateTenantSwitchLoginPolicy({ authMethod: "email" }, { email: false }),
    ).toMatchObject({ ok: false, reason: "method_disabled" });
  });

  it("requires provider provenance when the destination has a provider policy", () => {
    expect(
      evaluateTenantSwitchLoginPolicy({ authMethod: "oauth" }, { oauth: { google: true } }),
    ).toMatchObject({ ok: false, reason: "provider_provenance_required" });
    expect(
      evaluateTenantSwitchLoginPolicy(
        { authMethod: "oauth", oauthProvider: "Google" },
        { oauth: { google: false } },
      ),
    ).toMatchObject({ ok: false, reason: "provider_disabled" });
    expect(
      evaluateTenantSwitchLoginPolicy(
        { authMethod: "oidc", oidcProviderId: "okta" },
        { oidc: { okta: true } },
      ),
    ).toEqual({ ok: true, method: "oidc" });
  });
});

describe("policy lookups ignore prototype keys", () => {
  it("only an own false entry disables a direct method", () => {
    const inherited = Object.create({ email: false });
    expect(directLoginMethodDisabled(inherited, "email")).toBe(false);
    expect(directLoginMethodDisabled({ email: false }, "email")).toBe(true);
    expect(directLoginMethodDisabled(undefined, "email")).toBe(false);
  });

  it("treats a non-direct method name as disabled", () => {
    expect(directLoginMethodDisabled({}, "constructor" as never)).toBe(true);
  });

  it("provider lookups do not resolve prototype members", () => {
    for (const name of PROTOTYPE_NAMES) {
      expect(providerLoginMethodDisabled({ oauth: {} }, "oauth", name)).toBe(false);
      expect(providerLoginMethodDisabled({ oidc: {} }, "oidc", name)).toBe(false);
    }
    expect(providerLoginMethodDisabled({ oauth: { google: false } }, "oauth", " Google ")).toBe(
      true,
    );
  });
});
