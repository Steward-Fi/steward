import { describe, expect, it } from "bun:test";
import { createHmac } from "node:crypto";
import { decodeItfValue, parseItfTrace } from "../replay/itf";
import { ALL_MUTANTS, generateCorpus, killMutants, replayCorpus } from "../replay/itf-replay";
import { requestDigest } from "../replay/policy-approval-adapter";
import {
  auditHmacKeysForTrace,
  canonicalAuditJson,
  checkAuditTrace,
  checkGateReceipts,
  selfTest,
} from "../trace-checker";
import {
  adversarialAuditCases,
  adversarialGateCases,
  chainRows,
  FIXTURE_HMAC_KEY,
  toJsonl,
  validAuditDrafts,
  validGateReceipt,
} from "../trace-fixtures";

describe("trace-checker: audit log", () => {
  it("accepts a valid chained trace with HMAC verification", () => {
    const jsonl = toJsonl(chainRows(validAuditDrafts()));
    expect(checkAuditTrace(jsonl, { hmacKey: FIXTURE_HMAC_KEY })).toEqual([]);
  });

  it("matches the @stwd/db HMAC construction (prev_hash || canonical_json)", () => {
    const [row] = chainRows([
      { actor_type: "system", action: "auth.login", metadata: { b: 1, a: undefined } },
    ]);
    if (!row) throw new Error("fixture");
    const expected = createHmac("sha256", FIXTURE_HMAC_KEY)
      .update(new Uint8Array(32))
      .update(canonicalAuditJson(row))
      .digest("hex");
    expect(row.hmac).toBe(expected);
    expect(canonicalAuditJson(row)).toContain('"metadata":{"a":null,"b":1}');
  });

  it("checks each row under its own kid and rejects unknown or relabelled kids", () => {
    const k2 = new TextEncoder().encode("fixture-audit-key-k2-0123456789abcdef0123");
    const legacy = chainRows([{ actor_type: "system", action: "a.legacy", hmac_kid: "legacy" }]);
    const [first] = legacy;
    if (!first) throw new Error("fixture");
    const [second] = chainRows([{ actor_type: "system", action: "a.k2", hmac_kid: "k2" }], k2).map(
      (r) => ({ ...r, seq: 2, prev_hash: first.hmac }),
    );
    if (!second) throw new Error("fixture");
    const rekeyed = {
      ...second,
      hmac: createHmac("sha256", k2)
        .update(Buffer.from(first.hmac, "hex"))
        .update(canonicalAuditJson(second))
        .digest("hex"),
    };
    const keys = new Map([
      ["legacy", FIXTURE_HMAC_KEY],
      ["k2", k2],
    ]);
    expect(checkAuditTrace(toJsonl([first, rekeyed]), { hmacKeys: keys })).toEqual([]);
    const rules = (rows: unknown[], ring = keys) =>
      checkAuditTrace(toJsonl(rows), { hmacKeys: ring }).map((v) => v.rule);
    expect(rules([first, rekeyed], new Map([["legacy", FIXTURE_HMAC_KEY]]))).toContain(
      "AUDIT_HMAC_UNKNOWN_KID",
    );
    expect(rules([{ ...first, hmac_kid: null }, rekeyed])).toContain("AUDIT_HMAC");
  });

  it("runs keyring validation whenever any audit HMAC variable is set", () => {
    expect(auditHmacKeysForTrace({})).toEqual({ mode: "unauthenticated" });
    // Selector-only: no key configured, so the offline check must not pass silently.
    expect(() => auditHmacKeysForTrace({ STEWARD_AUDIT_HMAC_ACTIVE_KID: "k2" })).toThrow(
      "requires STEWARD_AUDIT_HMAC_KEYS",
    );
    expect(() => auditHmacKeysForTrace({ STEWARD_AUDIT_HMAC_KEYS: "" })).toThrow("set but empty");
    // No dev fallback offline, even with the opt-in.
    expect(() =>
      auditHmacKeysForTrace({ STEWARD_AUDIT_HMAC_KEY: "", STEWARD_ALLOW_DEV_SECRETS: "true" }),
    ).toThrow("set but empty");
    const ok = auditHmacKeysForTrace({ STEWARD_AUDIT_HMAC_KEY: "ab".repeat(32) });
    expect(ok.mode === "authenticated" && [...ok.keys.keys()]).toEqual(["legacy"]);
  });

  it("authenticates an own __proto__ key in keyed rows offline", () => {
    const k2 = new TextEncoder().encode("fixture-audit-key-k2-0123456789abcdef0123");
    const [row] = chainRows(
      [
        {
          actor_type: "system",
          action: "a.k2",
          hmac_kid: "k2",
          metadata: JSON.parse('{"n":{"__proto__":1}}'),
        },
      ],
      k2,
    );
    if (!row) throw new Error("fixture");
    const keys = new Map([["k2", k2]]);
    expect(checkAuditTrace(toJsonl([row]), { hmacKeys: keys })).toEqual([]);
    const edited = { ...row, metadata: { n: {} } };
    expect(checkAuditTrace(toJsonl([edited]), { hmacKeys: keys }).map((v) => v.rule)).toContain(
      "AUDIT_HMAC",
    );
  });

  for (const c of adversarialAuditCases()) {
    it(`rejects adversarial trace: ${c.name}`, () => {
      const rules = checkAuditTrace(c.jsonl, { hmacKey: FIXTURE_HMAC_KEY }).map((v) => v.rule);
      expect(rules).toContain(c.expectedRule);
    });
  }

  it("accepts an archived prefix only when explicitly allowed", () => {
    const rows = chainRows(validAuditDrafts())
      .filter((r) => r.tenant_id === "tenant-a")
      .slice(2);
    const jsonl = toJsonl(rows);
    expect(checkAuditTrace(jsonl).map((v) => v.rule)).toContain("AUDIT_SEQ_MONOTONIC");
    expect(checkAuditTrace(jsonl, { allowPrefixFloor: true }).map((v) => v.rule)).not.toContain(
      "AUDIT_SEQ_MONOTONIC",
    );
  });
});

describe("trace-checker: gate receipts", () => {
  it("accepts a fail-closed valid receipt", () => {
    expect(checkGateReceipts(toJsonl([validGateReceipt()]))).toEqual([]);
  });

  it("accepts a pretty-printed single receipt", () => {
    expect(checkGateReceipts(JSON.stringify(validGateReceipt(), null, 2))).toEqual([]);
  });

  for (const c of adversarialGateCases()) {
    it(`rejects adversarial receipt: ${c.name}`, () => {
      expect(checkGateReceipts(c.jsonl).map((v) => v.rule)).toContain(c.expectedRule);
    });
  }

  it("selftest passes", async () => {
    expect(await selfTest()).toEqual([]);
  });
});

describe("ITF decoding", () => {
  it("decodes tagged values", () => {
    const v = decodeItfValue({
      "#map": [[{ "#bigint": "1" }, { "#set": ["a"] }]],
    });
    expect(v instanceof Map).toBe(true);
    const inner = (v as Map<unknown, unknown>).get(1);
    expect(inner instanceof Set && inner.has("a")).toBe(true);
    expect(decodeItfValue({ "#tup": [{ "#bigint": "2" }, true] })).toEqual([2, true]);
  });

  it("fails closed on an empty trace", () => {
    expect(() => parseItfTrace('{"states":[]}', "empty")).toThrow("no states");
  });

  it("binds approval digests to the exact request", () => {
    expect(requestDigest(0, 5)).toBe(requestDigest(0, 5));
    expect(requestDigest(0, 5)).not.toBe(requestDigest(1, 5));
    expect(requestDigest(0, 5)).not.toBe(requestDigest(0, 1));
  });
});

describe("ITF replay against real Steward code", () => {
  // Small, fast corpus; the gate runs the full corpus.
  const corpus = generateCorpus({
    policyTraces: 200,
    tradingTraces: 400,
    credentialProxyTraces: 30,
    signerTraces: 12,
  });

  it("replays clean traces with full state parity and non-vacuous coverage", async () => {
    expect(corpus.signer.filter((t) => t.source.startsWith("trace_")).length).toBe(12);
    const summaries = await replayCorpus(corpus, "none");
    expect(summaries.map((s) => s.protocol)).toEqual([
      "policy_approval_lifecycle",
      "trading_session_policy",
      "credential_proxy_capability",
      "auth_session_tenant_switch",
      "onchain_protected_signer",
      "spend_attempt",
      "spend_recovery",
      "delegation_chains_attenuation",
      "oidc_pkce_auth_code",
      "safe_multisig_orchestrator",
      "token_revocation",
      "identity_key_rotation",
      "audit_hmac_rotation",
      "rls_readiness",
    ]);
    for (const s of summaries) expect(s.stepsReplayed).toBeGreaterThan(100);
    // Fourteen replayed protocols, including the Safe router on a fresh in-memory PGLite.
  }, 120_000);

  it("kills every injected protocol mutant", async () => {
    const results = await killMutants(corpus);
    expect(results.map((r) => r.mutant)).toEqual([...ALL_MUTANTS]);
    for (const r of results) {
      expect({ mutant: r.mutant, killed: r.killed }).toEqual({ mutant: r.mutant, killed: true });
      expect(r.detail).toContain("divergence");
      if (r.mutant.startsWith("safe_recheck_")) {
        const expected = r.mutant === "safe_recheck_ignore_terminal" ? "cancelled" : "pending";
        expect(r.detail).toContain(`recheck: proposal status "ready", model "${expected}"`);
      }
      if (r.mutant === "safe_submit_promote_changed_set") {
        // Promoting the raced set, not a changed rejection, is the kill.
        expect(r.detail).toMatch(
          /raceSign: proposal response \[.*"ready",\d+\], model \[.*"pending",\d+\]/,
        );
      }
      if (r.mutant === "safe_skip_ready") {
        // A different rejection reason is not a kill for this status guard.
        expect(r.detail).toContain('payload: outcome "payload", model "notReady"');
      }
    }
  }, 180_000);
});
