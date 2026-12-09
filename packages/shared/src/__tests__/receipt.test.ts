import { describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  canonicalizeReceiptJson,
  canonicalizeReceiptPayload,
  checkStewardReceiptSemantics,
  computeReceiptPayloadDigest,
  computeStewardRequestDigest,
  redactReceiptForAudit,
  STEWARD_RECEIPT_SCHEMA_VERSION,
  type StewardReceiptKind,
  type StewardReceiptPayload,
  validateStewardReceiptPayload,
} from "../receipt.js";

const D = "a".repeat(64);

function payload(kind: StewardReceiptKind = "wallet_sign"): StewardReceiptPayload {
  return {
    receiptId: `rcpt-${kind}`,
    schemaVersion: STEWARD_RECEIPT_SCHEMA_VERSION,
    kind,
    tenantId: "tenant-1",
    issuedAt: "2026-12-09T19:00:00.000Z",
    requestDigest: D,
    canonicalRequest: { to: "0xabc", value: "1000", chainId: 8453 },
    actor: { id: "agent-1", type: "agent" },
    authorityChain: [{ grantId: "g1", scopeHash: "b".repeat(64) }],
    policyDecision: {
      decision: "allow",
      evaluatedAt: "2026-12-09T18:59:59.000Z",
      policyVersion: "rev-1",
      ruleIds: ["spend-cap"],
    },
    approvals: [],
    executionClaim: { executionRef: "tx-1", chainId: 8453 },
    outcome: { status: "confirmed", txHash: "0xdead", observedAt: "2026-12-09T19:00:05.000Z" },
  };
}

describe("canonical JSON", () => {
  it("sorts keys and is insensitive to insertion order", () => {
    expect(canonicalizeReceiptJson({ b: 1, a: [true, null, "x"] })).toBe(
      '{"a":[true,null,"x"],"b":1}',
    );
    expect(canonicalizeReceiptJson({ a: 1, b: 2 })).toBe(canonicalizeReceiptJson({ b: 2, a: 1 }));
  });

  it("rejects non-finite numbers, non-plain objects and accessors", () => {
    expect(() => canonicalizeReceiptJson({ x: Number.NaN })).toThrow();
    expect(() => canonicalizeReceiptJson({ x: new Date() })).toThrow();
    const withGetter = Object.defineProperty({}, "x", { get: () => 1, enumerable: true });
    expect(() => canonicalizeReceiptJson(withGetter)).toThrow();
  });

  it("excludes rfc3161Checkpoint from the signed bytes", async () => {
    const p = payload();
    const before = await computeReceiptPayloadDigest(p);
    const withTs = {
      ...p,
      rfc3161Checkpoint: { messageImprintSha256: before, genTime: p.issuedAt, tokenBase64: "AAAA" },
    };
    expect(canonicalizeReceiptPayload(withTs)).toBe(canonicalizeReceiptPayload(p));
    expect(await computeReceiptPayloadDigest(withTs)).toBe(before);
  });

  it("digest changes when any signed field changes", async () => {
    const a = await computeReceiptPayloadDigest(payload());
    const p = payload();
    p.canonicalRequest.value = "1001";
    expect(await computeReceiptPayloadDigest(p)).not.toBe(a);
    expect(a).toMatch(/^[0-9a-f]{64}$/);
    expect(await computeStewardRequestDigest({ a: 1 })).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("schema validation", () => {
  for (const kind of ["wallet_sign", "safe_multisig", "provider_action"] as const) {
    it(`accepts a well-formed ${kind} payload`, () => {
      expect(validateStewardReceiptPayload(payload(kind))).toEqual([]);
    });
  }

  it("accepts outcome_unknown", () => {
    const p = payload();
    p.outcome = { status: "outcome_unknown", observedAt: p.issuedAt };
    expect(validateStewardReceiptPayload(p)).toEqual([]);
  });

  it("rejects unknown schema version, unknown kind, unknown fields and bad digests", () => {
    expect(
      validateStewardReceiptPayload({ ...payload(), schemaVersion: "steward.receipt.v2" }),
    ).toContain("payload.schemaVersion: unsupported schema version");
    expect(validateStewardReceiptPayload({ ...payload(), kind: "bridge" }).length).toBeGreaterThan(
      0,
    );
    expect(validateStewardReceiptPayload({ ...payload(), extra: 1 })).toContain(
      "payload.extra: unknown field",
    );
    expect(
      validateStewardReceiptPayload({ ...payload(), requestDigest: "A".repeat(64) }).length,
    ).toBe(1);
    expect(validateStewardReceiptPayload(null)).toEqual(["payload: must be an object"]);
  });
});

describe("semantic integrity", () => {
  it("rejects duplicate approvers and mismatched approval digests", () => {
    const p = payload("safe_multisig");
    p.approvals = [
      { approverId: "o1", requestDigest: D, policyRevision: "rev-1", approvedAt: p.issuedAt },
      { approverId: "o1", requestDigest: D, policyRevision: "rev-1", approvedAt: p.issuedAt },
      {
        approverId: "o2",
        requestDigest: "c".repeat(64),
        policyRevision: "rev-1",
        approvedAt: p.issuedAt,
      },
    ];
    const { errors } = checkStewardReceiptSemantics(p, "f".repeat(64));
    expect(errors.some((e) => e.includes("duplicate approverId"))).toBe(true);
    expect(errors.some((e) => e.includes("requestDigest does not match"))).toBe(true);
  });

  it("detects cyclic authority chains and unmet quorum", () => {
    const p = payload();
    p.authorityChain = [
      { grantId: "g1", parentGrantId: "g2", scopeHash: D },
      { grantId: "g2", parentGrantId: "g1", scopeHash: D },
    ];
    const { errors } = checkStewardReceiptSemantics(p, "f".repeat(64), { minApprovals: 2 });
    expect(errors).toContain("authorityChain: delegation cycle detected");
    expect(errors.some((e) => e.startsWith("quorum not met"))).toBe(true);
  });

  it("rejects mismatched rfc3161 imprint", () => {
    const p = payload();
    p.rfc3161Checkpoint = {
      messageImprintSha256: "e".repeat(64),
      genTime: p.issuedAt,
      tokenBase64: "AA==",
    };
    const { errors } = checkStewardReceiptSemantics(p, "f".repeat(64));
    expect(errors).toContain(
      "rfc3161Checkpoint: messageImprintSha256 does not match payload digest",
    );
  });
});

describe("redactReceiptForAudit", () => {
  it("strips emails, IPs, headers, bearer/secrets and metadata, keeps digests", async () => {
    const p = payload("provider_action");
    p.canonicalRequest = {
      operation: "gmail.send",
      recipient: "alice@example.com",
      clientIp: "10.1.2.3",
      headers: { authorization: "Bearer abcdefghijklmnop" },
      note: "token sk-live_abcdefghijklmnop here",
      apiKey: "plain",
      metadata: { reason: "quarterly payout" },
      actionDigest: `sha256:${"9".repeat(64)}`,
    };
    p.actor = { id: "bob@example.com", type: "user" };
    const originalDigest = await computeReceiptPayloadDigest(p);
    const r = await redactReceiptForAudit(p, { redactedAt: "2026-12-09T20:00:00.000Z" });
    const text = JSON.stringify(r);
    for (const leaked of [
      "alice@example.com",
      "10.1.2.3",
      "abcdefghijklmnop",
      "plain",
      "quarterly",
      "bob@",
    ]) {
      expect(text).not.toContain(leaked);
    }
    expect(r.canonicalRequest.operation).toBe("gmail.send");
    expect(r.canonicalRequest.actionDigest).toBe(`sha256:${"9".repeat(64)}`);
    expect(r.requestDigest).toBe(p.requestDigest);
    expect(r.authorityChain).toEqual(p.authorityChain);
    expect(r.outcome.txHash).toBe("0xdead");
    expect(r.redaction?.originalPayloadDigest).toBe(originalDigest);
    expect(validateStewardReceiptPayload(r)).toEqual([]);
    expect(checkStewardReceiptSemantics(r, await computeReceiptPayloadDigest(r)).errors).toEqual(
      [],
    );
  });

  it("keeps distinct approvers distinct after pseudonymization", async () => {
    const p = payload("safe_multisig");
    p.approvals = ["a@x.io", "b@x.io"].map((approverId) => ({
      approverId,
      requestDigest: D,
      policyRevision: "rev-1",
      approvedAt: p.issuedAt,
    }));
    const r = await redactReceiptForAudit(p);
    expect(r.approvals[0].approverId).not.toBe(r.approvals[1].approverId);
    expect(r.approvals.every((a) => a.requestDigest === D)).toBe(true);
  });
});

describe("sdk copy parity", () => {
  it("packages/sdk/src/receipt-format.ts is byte-identical to shared receipt.ts", () => {
    const shared = readFileSync(join(import.meta.dir, "..", "receipt.ts"), "utf8");
    const sdk = readFileSync(
      join(import.meta.dir, "..", "..", "..", "sdk", "src", "receipt-format.ts"),
      "utf8",
    );
    expect(sdk).toBe(shared);
  });
});
