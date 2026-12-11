import { describe, expect, it } from "bun:test";
import { committedUnitRlsUserId } from "../services/ordered-audit";

// #966: an independent committed unit binds `steward.user_id` only for a real
// user principal. Any other subject binds tenant-only, like the request scope,
// instead of failing the RLS context's UUID check (RLS_USER_CONTEXT_INVALID).
describe("committed unit RLS user binding", () => {
  it("binds a UUID user principal", () => {
    const userId = "6f1c2a4e-9b3d-4c8a-a1e2-3f4b5c6d7e8f";
    expect(committedUnitRlsUserId({ authType: "session-jwt", userId })).toBe(userId);
  });

  it("binds tenant-only for non-user and non-UUID subjects", () => {
    expect(committedUnitRlsUserId({ authType: "api-key" })).toBeUndefined();
    expect(
      committedUnitRlsUserId({ authType: "session-jwt", userId: "admin-mutations-admin" }),
    ).toBeUndefined();
    expect(committedUnitRlsUserId({ authType: "platform", subject: "platform" })).toBeUndefined();
    expect(committedUnitRlsUserId({ authType: "session-jwt", userId: "" })).toBeUndefined();
  });
});
