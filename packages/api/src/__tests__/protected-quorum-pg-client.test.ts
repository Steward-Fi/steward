import { describe, expect, test } from "bun:test";
import { getDatabaseIdentity, withRequestDatabase } from "@stwd/db";
import { errorCode, requestScopedHandle } from "./protected-quorum-pg-client";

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

  test("never echoes an unknown code-shaped token", () => {
    // A standalone identifier or a colon-delimited one is data unless it is
    // a known fixture code; both fall back to the class name.
    expect(errorCode(new Error("SECRET_VALUE"))).toBe("Error");
    expect(errorCode(new RangeError("SECRET_VALUE"))).toBe("RangeError");
    expect(errorCode(new Error("TENANT_API_KEY_ABC123: leaked detail"))).toBe("Error");
    expect(errorCode(new TypeError("UNKNOWN_IDENTIFIER:"))).toBe("TypeError");
    expect(errorCode(new Error("RLS_USER_CONTEXT_INVALID"))).toBe("RLS_USER_CONTEXT_INVALID");
    expect(errorCode(new Error("LOCK_ORDER_VIOLATION: class 5 after 8"))).toBe(
      "LOCK_ORDER_VIOLATION",
    );
    class LockOrderViolation extends Error {}
    expect(errorCode(new LockOrderViolation("lock order violation: class 5"))).toBe(
      "LockOrderViolation",
    );
  });

  test("each harness request owns a distinct database identity, like a Worker request", async () => {
    const pool = { marker: "shared pool" } as unknown as Parameters<typeof withRequestDatabase>[0];
    const identities: object[] = [];
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const first = withRequestDatabase(requestScopedHandle(pool), async () => {
      identities.push(getDatabaseIdentity());
      await gate;
      identities.push(getDatabaseIdentity());
    });
    await withRequestDatabase(requestScopedHandle(pool), async () => {
      identities.push(getDatabaseIdentity());
    });
    release();
    await first;
    expect(identities[0]).toBe(identities[2]);
    expect(identities[0]).not.toBe(identities[1]);
    // Without a per-request handle both requests collapse onto one identity,
    // which is what let one request tear down the other's vault override.
    const shared: object[] = [];
    await withRequestDatabase(pool, async () => shared.push(getDatabaseIdentity()));
    await withRequestDatabase(pool, async () => shared.push(getDatabaseIdentity()));
    expect(shared[0]).toBe(shared[1]);
  });
});
