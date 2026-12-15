import { describe, expect, test } from "bun:test";
import {
  MAX_GOVERNED_DISPATCH_SKEW_SECONDS,
  signGovernedDispatchRequest,
  validateGovernedDispatchUrl,
  verifyGovernedDispatchRequest,
} from "../governed-dispatch-auth.js";

const SECRET = "x".repeat(32);

describe("governed dispatch HMAC", () => {
  test("sign rejects short secrets", () => {
    expect(() => signGovernedDispatchRequest("short", "{}")).toThrow();
  });

  test("sign/verify round trip and format", () => {
    const { timestamp, signature } = signGovernedDispatchRequest(SECRET, "{}", 1_000);
    expect(timestamp).toBe("1000");
    expect(signature).toMatch(/^sha256=[0-9a-f]{64}$/);
    expect(
      verifyGovernedDispatchRequest({
        secret: SECRET,
        timestampHeader: timestamp,
        signatureHeader: signature,
        rawBody: "{}",
        nowSeconds: 1_000 + MAX_GOVERNED_DISPATCH_SKEW_SECONDS,
      }),
    ).toEqual({ ok: true });
  });

  test("verify fails closed", () => {
    const { timestamp, signature } = signGovernedDispatchRequest(SECRET, "{}", 1_000);
    const base = {
      secret: SECRET,
      timestampHeader: timestamp,
      signatureHeader: signature,
      rawBody: "{}",
      nowSeconds: 1_000,
    };
    expect(verifyGovernedDispatchRequest({ ...base, secret: undefined })).toMatchObject({
      code: "DISPATCH_AUTH_NOT_CONFIGURED",
      httpStatus: 503,
    });
    expect(verifyGovernedDispatchRequest({ ...base, secret: "short" })).toMatchObject({
      httpStatus: 503,
    });
    expect(verifyGovernedDispatchRequest({ ...base, rawBody: "{ }" })).toMatchObject({
      code: "DISPATCH_AUTH_INVALID",
      httpStatus: 401,
    });
    expect(verifyGovernedDispatchRequest({ ...base, nowSeconds: 1_061 })).toMatchObject({
      httpStatus: 401,
    });
    expect(verifyGovernedDispatchRequest({ ...base, nowSeconds: 939 })).toMatchObject({
      httpStatus: 401,
    });
    expect(verifyGovernedDispatchRequest({ ...base, signatureHeader: undefined })).toMatchObject({
      httpStatus: 401,
    });
    expect(verifyGovernedDispatchRequest({ ...base, timestampHeader: "1e3" })).toMatchObject({
      httpStatus: 401,
    });
    expect(
      verifyGovernedDispatchRequest({ ...base, signatureHeader: signature.toUpperCase() }),
    ).toMatchObject({ httpStatus: 401 });
    expect(
      verifyGovernedDispatchRequest({ ...base, signatureHeader: `${signature}00` }),
    ).toMatchObject({ httpStatus: 401 });
  });
});

describe("validateGovernedDispatchUrl", () => {
  test("accepts https and loopback http, normalizes trailing slash", () => {
    expect(validateGovernedDispatchUrl("https://proxy.internal/")).toBe("https://proxy.internal");
    expect(validateGovernedDispatchUrl("https://proxy.internal/base/")).toBe(
      "https://proxy.internal/base",
    );
    expect(validateGovernedDispatchUrl("http://127.0.0.1:8080")).toBe("http://127.0.0.1:8080");
    expect(validateGovernedDispatchUrl("http://localhost:1")).toBe("http://localhost:1");
    expect(validateGovernedDispatchUrl("http://[::1]:9/")).toBe("http://[::1]:9");
  });

  test("rejects unsafe URLs", () => {
    for (const bad of [
      "",
      "not a url",
      "ftp://proxy.internal",
      "http://proxy.internal",
      "https://user:pw@proxy.internal",
      "https://proxy.internal/?a=1",
      "https://proxy.internal/#x",
      "https://proxy.internal/?",
      " https://proxy.internal",
      "file:///etc/passwd",
    ]) {
      expect(() => validateGovernedDispatchUrl(bad)).toThrow();
    }
  });
});
