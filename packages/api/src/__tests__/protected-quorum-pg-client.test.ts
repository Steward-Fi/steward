import { describe, expect, test } from "bun:test";
import { errorCode } from "./protected-quorum-pg-client";

describe("protected quorum harness error code", () => {
  test("surfaces a leading code and never the message body", () => {
    expect(errorCode(new Error("REQUEST_DATABASE_REFLECTION_UNAVAILABLE"))).toBe(
      "REQUEST_DATABASE_REFLECTION_UNAVAILABLE",
    );
    expect(errorCode(new Error("RLS_TENANT_RAW_SQL_UNAVAILABLE: use the tenant handle"))).toBe(
      "RLS_TENANT_RAW_SQL_UNAVAILABLE",
    );
    expect(errorCode(new Error("password authentication failed for secret-value"))).toBe("Error");
    expect(errorCode(new TypeError("SECRET_VALUE is not a function"))).toBe("TypeError");
    expect(errorCode("REQUEST_DATABASE_REFLECTION_UNAVAILABLE")).toBe("string");
  });
});
