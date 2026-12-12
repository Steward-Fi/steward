import { describe, expect, it } from "bun:test";
import {
  directLoginMethodDisabled,
  evaluateTenantSwitchLoginPolicy,
  extractSessionProvenanceClaims,
  hasRecentOwnMfaStepUp,
  providerLoginMethodDisabled,
  readOwnStringClaim,
  resolveSessionLoginMethod,
  sessionHasRecentFactorEnrollmentStepUp,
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

  it("does not read authMethod or provider provenance through the claims prototype", () => {
    const inheritedMethod = Object.create({ authMethod: "email" }) as Record<string, unknown>;
    expect(evaluateTenantSwitchLoginPolicy(inheritedMethod, { email: true })).toMatchObject({
      ok: false,
      reason: "provenance_unverified",
    });

    const inheritedOauth = Object.assign(Object.create({ oauthProvider: "google" }), {
      authMethod: "oauth",
    }) as Record<string, unknown>;
    expect(
      evaluateTenantSwitchLoginPolicy(inheritedOauth, { oauth: { google: true } }),
    ).toMatchObject({
      ok: false,
      reason: "provider_provenance_required",
    });

    const inheritedOidc = Object.assign(Object.create({ oidcProviderId: "okta" }), {
      authMethod: "oidc",
    }) as Record<string, unknown>;
    expect(evaluateTenantSwitchLoginPolicy(inheritedOidc, { oidc: { okta: true } })).toMatchObject({
      ok: false,
      reason: "provider_provenance_required",
    });

    const inheritedAll = Object.create({
      authMethod: "oidc",
      oauthProvider: "google",
      oidcProviderId: "okta",
      oidcIssuer: "https://idp.example.test",
      samlIdpEntityId: "https://saml.example.test",
    }) as Record<string, unknown>;
    expect(readOwnStringClaim(inheritedAll, "samlIdpEntityId")).toBeUndefined();
    expect(readOwnStringClaim(inheritedAll, "oidcIssuer")).toBeUndefined();
    expect(extractSessionProvenanceClaims(inheritedAll)).toEqual({});
    expect(
      evaluateTenantSwitchLoginPolicy(extractSessionProvenanceClaims(inheritedAll), {
        email: true,
        oidc: { okta: true },
      }),
    ).toMatchObject({ ok: false, reason: "provenance_unverified" });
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

describe("hasRecentOwnMfaStepUp", () => {
  it("only admits an own, recent mfaVerifiedAt", () => {
    const now = 1_000_000;
    expect(hasRecentOwnMfaStepUp({ mfaVerifiedAt: now - 1_000 }, 60_000, now)).toBe(true);
    expect(hasRecentOwnMfaStepUp({ mfaVerifiedAt: now - 120_000 }, 60_000, now)).toBe(false);
    expect(hasRecentOwnMfaStepUp({}, 60_000, now)).toBe(false);
    expect(hasRecentOwnMfaStepUp(undefined, 60_000, now)).toBe(false);
    const inherited = Object.create({ mfaVerifiedAt: now }) as Record<string, unknown>;
    expect(hasRecentOwnMfaStepUp(inherited, 60_000, now)).toBe(false);
  });
});

describe("factor enrollment claims", () => {
  const now = 1_000_000;
  const fresh = { authMethod: "passkey", factorEnrollmentVerifiedAt: now };
  it("distinguishes sign-in from reauthentication when a factor already exists", () => {
    const email = { ...fresh, authMethod: "email" };
    expect(sessionHasRecentFactorEnrollmentStepUp(email, false, now)).toBe(true);
    expect(sessionHasRecentFactorEnrollmentStepUp(email, true, now)).toBe(false);
    expect(
      sessionHasRecentFactorEnrollmentStepUp({ ...email, mfaVerifiedAt: now }, true, now),
    ).toBe(true);
    expect(sessionHasRecentFactorEnrollmentStepUp(fresh, true, now + 300_000)).toBe(true);
    expect(sessionHasRecentFactorEnrollmentStepUp(fresh, true, now + 300_001)).toBe(false);
    expect(sessionHasRecentFactorEnrollmentStepUp(fresh, true, now - 1)).toBe(false);
  });
  it("requires own method and timestamp even with fresh inherited fields", () => {
    const inherited = { ...fresh, mfaVerifiedAt: now };
    for (const own of [{}, { authMethod: "passkey" }, { factorEnrollmentVerifiedAt: now }]) {
      const payload = Object.assign(Object.create(inherited), own);
      expect(sessionHasRecentFactorEnrollmentStepUp(payload, true, now)).toBe(false);
    }
  });
});
