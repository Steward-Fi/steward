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
