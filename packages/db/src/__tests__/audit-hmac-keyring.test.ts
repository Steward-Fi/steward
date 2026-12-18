import { afterEach, describe, expect, test } from "bun:test";
import { createHash, createHmac } from "node:crypto";
import { redactWebhookSecrets } from "../audit-chain";
import {
  __resetAuditHmacKeyringCacheForTests,
  __setAuditHmacFaultForTests,
  AuditHmacConfigError,
  auditHmacFault,
  auditHmacKeyFor,
  auditHmacSigner,
  canonicalAuditJsonValue,
  canonicalAuditRowJson,
  computeAuditRowHmac,
  getAuditHmacKeyring,
  parseAuditHmacKeyring,
} from "../audit-hmac-keyring";

const VARS = [
  "STEWARD_AUDIT_HMAC_KEY",
  "STEWARD_AUDIT_HMAC_KEYS",
  "STEWARD_AUDIT_HMAC_ACTIVE_KID",
  "NODE_ENV",
  "STEWARD_ALLOW_DEV_SECRETS",
] as const;
const saved = Object.fromEntries(VARS.map((v) => [v, process.env[v]]));
const K1 = "1".repeat(64);
const K2 = "2".repeat(64);
const K3 = "3".repeat(64);

function env(values: Partial<Record<(typeof VARS)[number], string>>) {
  for (const v of VARS) delete process.env[v];
  Object.assign(process.env, values);
  __resetAuditHmacKeyringCacheForTests();
}

function configError(values: Partial<Record<(typeof VARS)[number], string>>): string {
  env(values);
  try {
    getAuditHmacKeyring();
  } catch (error) {
    expect(error).toBeInstanceOf(AuditHmacConfigError);
    const message = (error as Error).message;
    // Never echo key material.
    for (const key of [K1, K2, K3]) expect(message).not.toContain(key.slice(0, 16));
    return message;
  }
  throw new Error("expected a config error");
}

afterEach(() => {
  process.env.NODE_ENV = "test";
  __setAuditHmacFaultForTests(null);
  env(saved as Record<string, string>);
  for (const v of VARS) if (saved[v] === undefined) delete process.env[v];
});

describe("audit HMAC keyring", () => {
  test("the legacy key alone signs as kid legacy, unchanged", () => {
    env({ STEWARD_AUDIT_HMAC_KEY: K1, NODE_ENV: "production" });
    expect(auditHmacSigner().kid).toBe("legacy");
    expect(auditHmacKeyFor(null)).toEqual(auditHmacKeyFor("legacy"));
    expect(auditHmacKeyFor("k2")).toBeNull();
  });

  test("keyring: one active kid signs, the legacy key stays verify-only", () => {
    env({
      STEWARD_AUDIT_HMAC_KEY: K1,
      STEWARD_AUDIT_HMAC_KEYS: JSON.stringify([
        { kid: "k2", key: K2, state: "active" },
        { kid: "k3", key: K3, state: "verify" },
      ]),
      STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
    });
    expect(auditHmacSigner().kid).toBe("k2");
    expect([...getAuditHmacKeyring().keys.keys()].sort()).toEqual(["k2", "k3", "legacy"]);
  });

  test("the legacy key may stay active while new kids are staged", () => {
    env({
      STEWARD_AUDIT_HMAC_KEY: K1,
      STEWARD_AUDIT_HMAC_KEYS: JSON.stringify([{ kid: "k2", key: K2, state: "verify" }]),
      STEWARD_AUDIT_HMAC_ACTIVE_KID: "legacy",
    });
    expect(auditHmacSigner().kid).toBe("legacy");
  });

  test("config errors fail closed without key material", () => {
    const keys = (...e: object[]) => JSON.stringify(e);
    expect(configError({ STEWARD_AUDIT_HMAC_KEYS: `[{"kid":"k2","key":"${K2}"` })).toContain(
      "not valid JSON",
    );
    expect(
      configError({
        STEWARD_AUDIT_HMAC_KEYS: keys(
          { kid: "k2", key: K2, state: "active" },
          { kid: "k2", key: K3, state: "verify" },
        ),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
      }),
    ).toContain("duplicate");
    expect(
      configError({
        STEWARD_AUDIT_HMAC_KEYS: keys(
          { kid: "k2", key: K2, state: "active" },
          { kid: "k3", key: K2, state: "verify" },
        ),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
      }),
    ).toContain("same key material");
    expect(
      configError({
        STEWARD_AUDIT_HMAC_KEY: K2,
        STEWARD_AUDIT_HMAC_KEYS: keys({ kid: "k3", key: K2, state: "active" }),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "k3",
      }),
    ).toContain("same key material");
    expect(
      configError({
        STEWARD_AUDIT_HMAC_KEYS: keys({ kid: "k2", key: K2, state: "verify" }),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
      }),
    ).toContain("exactly one");
    expect(
      configError({
        STEWARD_AUDIT_HMAC_KEYS: keys(
          { kid: "k2", key: K2, state: "active" },
          { kid: "k3", key: K3, state: "active" },
        ),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
      }),
    ).toContain("exactly one");
    expect(
      configError({
        STEWARD_AUDIT_HMAC_KEY: K1,
        STEWARD_AUDIT_HMAC_KEYS: keys({ kid: "k2", key: K2, state: "active" }),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "legacy",
      }),
    ).toContain("exactly one");
    expect(
      configError({ STEWARD_AUDIT_HMAC_KEYS: keys({ kid: "k2", key: K2, state: "active" }) }),
    ).toContain("ACTIVE_KID is required");
    expect(
      configError({
        STEWARD_AUDIT_HMAC_KEYS: keys({ kid: "k2", key: K2, state: "active" }),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "k9",
      }),
    ).toContain("does not name");
    expect(
      configError({ STEWARD_AUDIT_HMAC_KEY: K1, STEWARD_AUDIT_HMAC_ACTIVE_KID: "legacy" }),
    ).toContain("requires STEWARD_AUDIT_HMAC_KEYS");
    expect(
      configError({
        STEWARD_AUDIT_HMAC_KEY: K1,
        STEWARD_AUDIT_HMAC_KEYS: keys({ kid: "legacy", key: K2, state: "active" }),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "legacy",
      }),
    ).toContain("reserved");
    expect(
      configError({
        STEWARD_AUDIT_HMAC_KEYS: keys({ kid: "bad kid", key: K2, state: "active" }),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "bad kid",
      }),
    ).toContain(".kid must match");
    expect(
      configError({
        STEWARD_AUDIT_HMAC_KEYS: keys({ kid: "k2", key: K2, state: "active", extra: 1 }),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
      }),
    ).toContain("exactly {kid, key, state}");
  });

  test("every key meets the entropy floor", () => {
    expect(configError({ STEWARD_AUDIT_HMAC_KEY: "ab".repeat(31) })).toContain("too weak");
    expect(
      configError({
        STEWARD_AUDIT_HMAC_KEY: K1,
        STEWARD_AUDIT_HMAC_KEYS: JSON.stringify([{ kid: "k2", key: "short", state: "active" }]),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
      }),
    ).toContain("STEWARD_AUDIT_HMAC_KEYS[0].key is too weak");
  });

  test("production never falls back to the dev key", () => {
    expect(configError({ NODE_ENV: "production", STEWARD_ALLOW_DEV_SECRETS: "true" })).toContain(
      "required in production",
    );
    expect(
      configError({
        NODE_ENV: "production",
        STEWARD_AUDIT_HMAC_KEYS: JSON.stringify([
          {
            kid: "k2",
            key: "dev-audit-hmac-key-do-not-use-in-production-aaaaaaaaaaaaaaaaaaaaaaaa",
            state: "active",
          },
        ]),
        STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
      }),
    ).toContain("dev key in production");
    expect(configError({})).toContain("STEWARD_ALLOW_DEV_SECRETS");
    env({ STEWARD_ALLOW_DEV_SECRETS: "true" });
    expect(auditHmacSigner().kid).toBe("legacy");
  });

  test("production rejects the dev key on every path, raw or hex", () => {
    const dev = "dev-audit-hmac-key-do-not-use-in-production-aaaaaaaaaaaaaaaaaaaaaaaa";
    for (const form of [dev, Buffer.from(dev).toString("hex")]) {
      expect(configError({ NODE_ENV: "production", STEWARD_AUDIT_HMAC_KEY: form })).toContain(
        "dev key in production",
      );
      expect(
        configError({
          NODE_ENV: "production",
          STEWARD_AUDIT_HMAC_KEY: K1,
          STEWARD_AUDIT_HMAC_KEYS: JSON.stringify([{ kid: "k2", key: form, state: "active" }]),
          STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
        }),
      ).toContain("dev key in production");
    }
  });

  test("an empty variable is a config error, never unset", () => {
    for (const name of [
      "STEWARD_AUDIT_HMAC_KEY",
      "STEWARD_AUDIT_HMAC_KEYS",
      "STEWARD_AUDIT_HMAC_ACTIVE_KID",
    ] as const) {
      for (const nodeEnv of ["production", "development"]) {
        expect(
          configError({
            NODE_ENV: nodeEnv,
            STEWARD_ALLOW_DEV_SECRETS: "true",
            STEWARD_AUDIT_HMAC_KEY: K1,
            [name]: "",
          }),
        ).toContain(`${name} is set but empty`);
      }
    }
  });

  test("keys equal as HMAC-SHA256 keys are duplicates even with distinct bytes", () => {
    const base = "4f".repeat(32);
    const long = "5a".repeat(80);
    const longHash = createHash("sha256").update(Buffer.from(long, "hex")).digest("hex");
    for (const [a, b] of [
      [base, `${base}00`],
      [long, longHash],
    ]) {
      expect(
        configError({
          STEWARD_AUDIT_HMAC_KEY: a,
          STEWARD_AUDIT_HMAC_KEYS: JSON.stringify([{ kid: "k2", key: b, state: "active" }]),
          STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2",
        }),
      ).toContain("same key material");
      // Same verdict as HMAC itself: both keys produce identical MACs.
      const mac = (k: string) =>
        createHmac("sha256", Buffer.from(k, "hex")).update("x").digest("hex");
      expect(mac(a)).toBe(mac(b));
    }
  });

  test("parseAuditHmacKeyring never reads process.env", () => {
    env({ STEWARD_AUDIT_HMAC_KEY: K1 });
    expect(() => parseAuditHmacKeyring({})).toThrow("STEWARD_AUDIT_HMAC_KEY is required");
  });

  test("an own __proto__ key is part of keyed rows' MAC input; legacy encoding is unchanged", () => {
    const withProto = JSON.parse('{"meta":{"__proto__":{"x":1},"a":1}}') as Record<string, unknown>;
    const without = { meta: { a: 1 } };
    expect(canonicalAuditRowJson(withProto, "k2")).toBe('{"meta":{"__proto__":{"x":1},"a":1}}');
    expect(canonicalAuditRowJson(without, "k2")).toBe('{"meta":{"a":1}}');
    // NULL-kid rows keep the original bytes so stored legacy MACs still verify.
    expect(canonicalAuditRowJson(withProto, null)).toBe('{"meta":{"a":1}}');
    expect(JSON.stringify(canonicalAuditJsonValue(withProto))).toContain("__proto__");
  });

  test("the writer's redaction drops prototype-bearing metadata keys", () => {
    const raw = JSON.parse(
      '{"__proto__":{"a":1},"constructor":2,"prototype":3,"n":{"__proto__":4,"ok":5},"apiKey":"s"}',
    ) as Record<string, unknown>;
    expect(JSON.stringify(canonicalAuditJsonValue(redactWebhookSecrets(raw)))).toBe(
      '{"apiKey":"[REDACTED]","n":{"ok":5}}',
    );
  });

  test("the kid is bound into the MAC; NULL keeps the legacy preimage", () => {
    const key = new Uint8Array(32).fill(7);
    const prev = new Uint8Array(32);
    const fields = { tenant_id: "t", seq: 1, action: "a" };
    const legacy = Buffer.from(computeAuditRowHmac(key, prev, fields, null)).toString("hex");
    const tagged = Buffer.from(computeAuditRowHmac(key, prev, fields, "legacy")).toString("hex");
    const other = Buffer.from(computeAuditRowHmac(key, prev, fields, "k2")).toString("hex");
    expect(new Set([legacy, tagged, other]).size).toBe(3);
  });

  test("the fault seam is refused unless NODE_ENV is exactly test", () => {
    for (const nodeEnv of [undefined, "staging", "production", "development", "Test", ""]) {
      if (nodeEnv === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = nodeEnv;
      expect(() => __setAuditHmacFaultForTests("unbound_kid")).toThrow("test-only");
      expect(() => __setAuditHmacFaultForTests(null)).toThrow("test-only");
      expect(auditHmacFault()).toBeNull();
    }
    process.env.NODE_ENV = "test";
    __setAuditHmacFaultForTests("unbound_kid");
    expect(auditHmacFault()).toBe("unbound_kid");
    __setAuditHmacFaultForTests(null);
    expect(auditHmacFault()).toBeNull();
  });
});
