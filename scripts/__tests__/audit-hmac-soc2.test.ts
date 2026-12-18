import { describe, expect, test } from "bun:test";
import { checkAuditHmacKeyring } from "../lib/audit-hmac-soc2";

const A = "4f".repeat(32);
const B = "5e".repeat(32);
const ring = (key: string) => JSON.stringify([{ kid: "k2", key, state: "active" }]);

describe("SOC2 CC7.2 audit HMAC keyring", () => {
  test("a keyring-only deployment passes; nothing configured fails in production", () => {
    const r = checkAuditHmacKeyring({
      NODE_ENV: "production",
      STEWARD_AUDIT_HMAC_KEYS: ring(B),
      STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
    });
    expect(r).toMatchObject({ id: "audit_hmac_key_set", status: "pass" });
    expect(r.reason).not.toContain(B);
    expect(checkAuditHmacKeyring({ NODE_ENV: "production" }).status).toBe("fail");
    expect(checkAuditHmacKeyring({}).status).toBe("warn");
  });

  test("an invalid keyring fails with the shared validator's reason and no key material", () => {
    const r = checkAuditHmacKeyring({ STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2" });
    expect(r).toMatchObject({ id: "audit_hmac_keyring_valid", status: "fail" });
    const empty = checkAuditHmacKeyring({ STEWARD_AUDIT_HMAC_KEY: A, STEWARD_AUDIT_HMAC_KEYS: "" });
    expect(empty.reason).toContain("set but empty");
    const twin = checkAuditHmacKeyring({
      STEWARD_AUDIT_HMAC_KEY: A,
      STEWARD_AUDIT_HMAC_KEYS: ring(`${A}00`),
      STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
    });
    expect(twin.reason).toContain("same key material");
    expect(twin.reason).not.toContain(A);
  });

  test("every configured audit key, including the active keyring key, is isolated", () => {
    for (const other of ["STEWARD_JWT_SECRET", "STEWARD_MASTER_PASSWORD"]) {
      const r = checkAuditHmacKeyring({
        STEWARD_AUDIT_HMAC_KEY: A,
        STEWARD_AUDIT_HMAC_KEYS: ring(B),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
        [other]: B,
      });
      expect(r).toMatchObject({ id: "audit_hmac_key_isolation", status: "fail" });
      expect(r.reason).not.toContain(B);
    }
  });
});
