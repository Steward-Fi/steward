import { describe, expect, it } from "bun:test";
import { tenantContextFromAuthenticatedPrincipal } from "@stwd/db";
import { committedUnitRlsUserId } from "../services/ordered-audit";

// #966: an independent committed unit binds `steward.user_id` by principal
// TYPE, as the request path does. A user principal's id passes through
// unchanged so the RLS context still rejects a malformed one; a non-user
// principal binds tenant-only even when a userId is present on the context.
const TENANT_ID = "ordered-audit-principal-tenant";
const USER_ID = "6f1c2a4e-9b3d-4c8a-a1e2-3f4b5c6d7e8f";

function bind(principal: Parameters<typeof committedUnitRlsUserId>[0]) {
  return tenantContextFromAuthenticatedPrincipal({
    tenantId: TENANT_ID,
    method: principal.authType ?? "session",
    subject: principal.subject ?? principal.userId ?? TENANT_ID,
    userId: committedUnitRlsUserId(principal),
  });
}

describe("committed unit RLS user binding", () => {
  it("binds a valid user UUID for a human session", () => {
    for (const authType of ["session-jwt", "dashboard-jwt", "user-wallet-signer"]) {
      expect(committedUnitRlsUserId({ authType, userId: USER_ID })).toBe(USER_ID);
      expect(bind({ authType, userId: USER_ID }).userId).toBe(USER_ID);
    }
  });

  it("still rejects a malformed human user id instead of running tenant-only", () => {
    const principal = { authType: "session-jwt", userId: "not-a-uuid" };
    expect(committedUnitRlsUserId(principal)).toBe("not-a-uuid");
    expect(() => bind(principal)).toThrow("RLS_USER_CONTEXT_INVALID");
  });

  it("gives an agent token no user binding even with a UUID userId", () => {
    const principal = { authType: "agent-token", userId: USER_ID };
    expect(committedUnitRlsUserId(principal)).toBeUndefined();
    expect(bind(principal).userId).toBeUndefined();
  });

  it("binds tenant-only for API key, app secret and platform principals", () => {
    for (const authType of ["api-key", "app-secret", "application-principal", "platform"]) {
      expect(committedUnitRlsUserId({ authType, userId: USER_ID })).toBeUndefined();
    }
    expect(committedUnitRlsUserId({ userId: USER_ID })).toBeUndefined();
  });
});
