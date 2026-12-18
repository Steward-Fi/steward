import { describe, expect, test } from "bun:test";
import { createHash, randomBytes } from "node:crypto";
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

  test("isolation compares effective key bytes, not only configured strings", () => {
    // Synthetic material generated per run: never printed, never a real secret.
    const secret = `s${randomBytes(24).toString("base64url")}`;
    const asHex = Buffer.from(secret, "utf8").toString("hex");
    const padded = `${asHex}00`;
    const long = `l${randomBytes(60).toString("base64url")}`;
    const longHash = createHash("sha256").update(long, "utf8").digest("hex");
    const cases: [string, Record<string, string>][] = [
      // A hex audit key decoding to the JWT secret's UTF-8 bytes.
      ["STEWARD_JWT_SECRET", { STEWARD_AUDIT_HMAC_KEY: asHex }],
      // A verify-only keyring key equal to the master password's bytes.
      [
        "STEWARD_MASTER_PASSWORD",
        {
          STEWARD_AUDIT_HMAC_KEY: A,
          STEWARD_AUDIT_HMAC_KEYS: JSON.stringify([
            { kid: "k2", key: B, state: "active" },
            { kid: "k3", key: asHex, state: "verify" },
          ]),
          STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
        },
      ],
      // HMAC-block equivalents: trailing zero byte, and a long secret vs its SHA-256.
      ["STEWARD_JWT_SECRET", { STEWARD_AUDIT_HMAC_KEY: padded }],
      ["STEWARD_EXECUTION_AUTH_SECRET", { STEWARD_AUDIT_HMAC_KEY: asHex }],
    ];
    for (const [other, audit] of cases) {
      const r = checkAuditHmacKeyring({
        ...audit,
        [other]: other.startsWith("STEWARD_EXEC") ? `v1:${secret}` : secret,
      });
      expect({ other, status: r.status, id: r.id }).toEqual({
        other,
        status: "fail",
        id: "audit_hmac_key_isolation",
      });
      for (const v of [secret, asHex]) expect(r.reason.includes(v)).toBe(false);
    }
    const r = checkAuditHmacKeyring({ STEWARD_AUDIT_HMAC_KEY: longHash, STEWARD_JWT_SECRET: long });
    expect(r.id).toBe("audit_hmac_key_isolation");
    // Unrelated secrets still pass.
    expect(
      checkAuditHmacKeyring({ STEWARD_AUDIT_HMAC_KEY: asHex, STEWARD_JWT_SECRET: `${secret}x` })
        .status,
    ).toBe("pass");
  });

  test("isolation covers the trimmed master password, the JWT fallback and raw exec entries", () => {
    // Synthetic material generated per run: never printed, never a real secret.
    const secret = `s${randomBytes(24).toString("base64url")}`;
    const asHex = Buffer.from(secret, "utf8").toString("hex");
    const hexEntry = randomBytes(32).toString("hex");
    const cases: [string, Record<string, string>][] = [
      // The vault trims the master password before scrypt.
      [
        "trimmed master",
        { STEWARD_AUDIT_HMAC_KEY: asHex, STEWARD_MASTER_PASSWORD: ` ${secret}\n` },
      ],
      // getJwtSecret falls back to STEWARD_SESSION_SECRET when the canonical one is unset.
      ["session fallback bytes", { STEWARD_AUDIT_HMAC_KEY: asHex, STEWARD_SESSION_SECRET: secret }],
      ["session fallback raw", { STEWARD_AUDIT_HMAC_KEY: secret, STEWARD_SESSION_SECRET: secret }],
      // A hex audit key literally equal to an execution-auth entry's secret string.
      [
        "raw exec entry",
        {
          STEWARD_AUDIT_HMAC_KEY: hexEntry,
          STEWARD_EXECUTION_AUTH_SECRET: `v1:${hexEntry},v0:${randomBytes(32).toString("hex")}`,
        },
      ],
    ];
    for (const [name, env] of cases) {
      const r = checkAuditHmacKeyring(env);
      expect({ name, id: r.id, status: r.status }).toEqual({
        name,
        id: "audit_hmac_key_isolation",
        status: "fail",
      });
      for (const v of [secret, asHex, hexEntry]) expect(r.reason.includes(v)).toBe(false);
    }
    // The canonical JWT secret wins: an unused fallback is not the effective secret.
    expect(
      checkAuditHmacKeyring({
        STEWARD_AUDIT_HMAC_KEY: asHex,
        STEWARD_SESSION_SECRET: secret,
        STEWARD_JWT_SECRET: `${secret}x`,
      }).status,
    ).toBe("pass");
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
