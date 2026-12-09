import { beforeAll, describe, expect, it } from "bun:test";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { exportJWK, exportSPKI, generateKeyPair, type JWK } from "jose";
import {
  attachRfc3161Checkpoint,
  buildStewardReceiptBundle,
  redactReceiptForAudit,
  STEWARD_RECEIPT_SCHEMA_VERSION,
  type StewardReceiptKind,
  type StewardReceiptPayload,
  type StewardSignedReceipt,
  signStewardReceipt,
  verifyStewardReceipt,
  verifyStewardReceiptBundle,
} from "../receipt-verifier";
import { runVerifyReceiptCli } from "../verify-receipt-cli";

const D = "a".repeat(64);

type KeyPair = Awaited<ReturnType<typeof generateKeyPair>>;
let ed: KeyPair;
let p256: KeyPair;
let other: KeyPair;
let jwks: { keys: JWK[] };

function payload(kind: StewardReceiptKind = "wallet_sign"): StewardReceiptPayload {
  const base: StewardReceiptPayload = {
    receiptId: `rcpt-${kind}`,
    schemaVersion: STEWARD_RECEIPT_SCHEMA_VERSION,
    kind,
    tenantId: "tenant-1",
    issuedAt: "2026-12-09T19:00:00.000Z",
    requestDigest: D,
    canonicalRequest: { to: "0xrecipient", value: "1000", chainId: 8453 },
    actor: { id: "agent-1", type: "agent" },
    authorityChain: [
      { grantId: "root", scopeHash: "b".repeat(64) },
      {
        grantId: "child",
        parentGrantId: "root",
        policyRevision: "rev-1",
        scopeHash: "c".repeat(64),
      },
    ],
    policyDecision: {
      decision: "allow",
      evaluatedAt: "2026-12-09T18:59:59.000Z",
      policyVersion: "rev-1",
      ruleIds: ["spend-cap"],
    },
    approvals: [],
    executionClaim: { executionRef: "tx-1", chainId: 8453, signerBackend: "vault" },
    outcome: { status: "confirmed", txHash: "0xdead", observedAt: "2026-12-09T19:00:05.000Z" },
  };
  if (kind === "safe_multisig") {
    base.policyDecision.decision = "require_approval";
    base.approvals = ["officer-1", "officer-2"].map((approverId) => ({
      approverId,
      requestDigest: D,
      policyRevision: "rev-1",
      approvedAt: "2026-12-09T18:59:59.500Z",
    }));
  }
  if (kind === "provider_action") {
    base.canonicalRequest = {
      operationKey: "gmail.send",
      actionDigest: `sha256:${"9".repeat(64)}`,
    };
    base.executionClaim = { executionRef: "case-1", signerBackend: "provider" };
    base.outcome = {
      status: "confirmed",
      providerCorrelationId: "msg-1",
      observedAt: base.issuedAt,
    };
  }
  return base;
}

const signEd = (p: StewardReceiptPayload) =>
  signStewardReceipt(p, ed.privateKey, { kid: "ed-1", alg: "EdDSA" });

beforeAll(async () => {
  ed = await generateKeyPair("EdDSA", { crv: "Ed25519", extractable: true });
  p256 = await generateKeyPair("ES256", { extractable: true });
  other = await generateKeyPair("EdDSA", { crv: "Ed25519", extractable: true });
  jwks = {
    keys: [
      { ...(await exportJWK(ed.publicKey)), kid: "ed-1", alg: "EdDSA" },
      { ...(await exportJWK(p256.publicKey)), kid: "p256-1", alg: "ES256" },
    ],
  };
});

describe("sign + verify", () => {
  for (const kind of ["wallet_sign", "safe_multisig", "provider_action"] as const) {
    it(`Ed25519 round-trips a ${kind} receipt`, async () => {
      const r = await signEd(payload(kind));
      expect(r.proof.jws).toMatch(/^[A-Za-z0-9_-]+\.\.[A-Za-z0-9_-]+$/);
      const v = await verifyStewardReceipt(r, jwks);
      expect(v.errors).toEqual([]);
      expect(v).toMatchObject({ valid: true, keyId: "ed-1", kind, payloadDigest: r.payloadDigest });
    });
  }

  it("ES256 round-trips", async () => {
    const r = await signStewardReceipt(payload("safe_multisig"), p256.privateKey, {
      kid: "p256-1",
      alg: "ES256",
    });
    expect((await verifyStewardReceipt(r, jwks)).valid).toBe(true);
  });

  it("verifies against a pinned PEM key", async () => {
    const r = await signEd(payload());
    const pem = await exportSPKI(ed.publicKey);
    expect((await verifyStewardReceipt(r, { kid: "ed-1", pem })).valid).toBe(true);
  });

  it("accepts outcome_unknown as valid with a warning", async () => {
    const p = payload();
    p.outcome = { status: "outcome_unknown", observedAt: p.issuedAt };
    const v = await verifyStewardReceipt(await signEd(p), jwks);
    expect(v.valid).toBe(true);
    expect(v.warnings.some((w) => w.includes("unknown"))).toBe(true);
    expect(
      (await verifyStewardReceipt(await signEd(p), jwks, { failOnWarnings: true })).valid,
    ).toBe(false);
  });

  it("makes no network calls", async () => {
    const original = globalThis.fetch;
    let called = false;
    globalThis.fetch = (() => {
      called = true;
      throw new Error("network");
    }) as unknown as typeof fetch;
    try {
      expect((await verifyStewardReceipt(await signEd(payload()), jwks)).valid).toBe(true);
    } finally {
      globalThis.fetch = original;
    }
    expect(called).toBe(false);
  });
});

describe("tamper detection", () => {
  const tamper = async (mutate: (r: StewardSignedReceipt) => void) => {
    const r = structuredClone(await signEd(payload())) as StewardSignedReceipt;
    mutate(r);
    return verifyStewardReceipt(r, jwks);
  };

  it("detects tampered amount", async () => {
    const v = await tamper((r) => {
      r.payload.canonicalRequest.value = "999999";
    });
    expect(v.valid).toBe(false);
    expect(v.errors.some((e) => e.includes("payloadDigest"))).toBe(true);
  });

  it("detects tampered recipient even when payloadDigest is recomputed", async () => {
    const r = structuredClone(await signEd(payload())) as StewardSignedReceipt;
    r.payload.canonicalRequest.to = "0xattacker";
    const { computeReceiptPayloadDigest } = await import("../receipt-verifier");
    r.payloadDigest = await computeReceiptPayloadDigest(r.payload);
    const v = await verifyStewardReceipt(r, jwks);
    expect(v.valid).toBe(false);
    expect(v.errors).toContain("proof: signature verification failed");
  });

  it("detects tampered outcome", async () => {
    const v = await tamper((r) => {
      r.payload.outcome.status = "failed";
    });
    expect(v.valid).toBe(false);
  });

  it("rejects wrong key and unknown kid", async () => {
    const r = await signStewardReceipt(payload(), other.privateKey, { kid: "ed-1", alg: "EdDSA" });
    expect((await verifyStewardReceipt(r, jwks)).errors).toContain(
      "proof: signature verification failed",
    );
    const unknown = await signStewardReceipt(payload(), ed.privateKey, {
      kid: "nope",
      alg: "EdDSA",
    });
    expect((await verifyStewardReceipt(unknown, jwks)).errors).toContain(
      "proof: unknown signing key id",
    );
  });

  it("rejects unknown schema version and unexpected proof fields", async () => {
    expect(
      (
        await tamper((r) => {
          (r as { schemaVersion: string }).schemaVersion = "steward.receipt.v9";
        })
      ).valid,
    ).toBe(false);
    expect(
      (
        await tamper((r) => {
          r.proof.kid = "p256-1";
        })
      ).valid,
    ).toBe(false);
  });

  it("rejects an expired signing key at verifyAt", async () => {
    const r = await signEd(payload());
    const expiring = {
      keys: [{ ...jwks.keys[0], exp: Date.parse("2026-01-01T00:00:00Z") / 1000 }],
    };
    const v = await verifyStewardReceipt(r, expiring, { verifyAt: "2026-12-09T19:00:00Z" });
    expect(v.errors).toContain("proof: signing key expired at verifyAt");
    expect((await verifyStewardReceipt(r, expiring)).valid).toBe(true);
  });

  it("rejects duplicate officer approvers", async () => {
    const p = payload("safe_multisig");
    p.approvals[1].approverId = "officer-1";
    const v = await verifyStewardReceipt(await signEd(p), jwks);
    expect(v.valid).toBe(false);
    expect(v.errors.some((e) => e.includes("duplicate approverId"))).toBe(true);
  });

  it("rejects approval bound to a different requestDigest", async () => {
    const p = payload("safe_multisig");
    p.approvals[0].requestDigest = "d".repeat(64);
    const v = await verifyStewardReceipt(await signEd(p), jwks);
    expect(v.valid).toBe(false);
  });

  it("enforces strict quorum", async () => {
    const r = await signEd(payload("safe_multisig"));
    expect((await verifyStewardReceipt(r, jwks, { minApprovals: 2 })).valid).toBe(true);
    expect((await verifyStewardReceipt(r, jwks, { minApprovals: 3 })).valid).toBe(false);
  });

  it("rejects cyclic authority chains", async () => {
    const p = payload();
    p.authorityChain[0].parentGrantId = "child";
    const v = await verifyStewardReceipt(await signEd(p), jwks);
    expect(v.errors).toContain("authorityChain: delegation cycle detected");
  });

  it("binds RFC 3161 imprints and rejects mismatches", async () => {
    const r = await signEd(payload());
    const ok = attachRfc3161Checkpoint(r, {
      messageImprintSha256: r.payloadDigest,
      genTime: "2026-12-09T19:00:06Z",
      tokenBase64: "MIIB",
    });
    expect((await verifyStewardReceipt(ok, jwks)).valid).toBe(true);
    expect(() =>
      attachRfc3161Checkpoint(r, {
        messageImprintSha256: D,
        genTime: "2026-12-09T19:00:06Z",
        tokenBase64: "MIIB",
      }),
    ).toThrow();
    const bad = structuredClone(ok) as StewardSignedReceipt;
    bad.payload.rfc3161Checkpoint!.messageImprintSha256 = "e".repeat(64);
    const v = await verifyStewardReceipt(bad, jwks);
    expect(v.errors).toContain(
      "rfc3161Checkpoint: messageImprintSha256 does not match payload digest",
    );
  });

  it("never echoes key material in errors", async () => {
    const v = await verifyStewardReceipt({ junk: true }, jwks);
    expect(v.valid).toBe(false);
    expect(JSON.stringify(v)).not.toContain(jwks.keys[0].x as string);
  });
});

describe("redacted audit export", () => {
  it("re-signed redacted receipt verifies and keeps the original proof provenance", async () => {
    const p = payload("provider_action");
    p.canonicalRequest.recipient = "alice@example.com";
    p.canonicalRequest.headers = { authorization: "Bearer abcdefghijklmnop" };
    const original = await signEd(p);
    const redacted = await redactReceiptForAudit(original);
    expect(JSON.stringify(redacted)).not.toContain("alice@example.com");
    expect(redacted.redaction?.originalPayloadDigest).toBe(original.payloadDigest);
    expect(redacted.redaction?.originalProof?.jws).toBe(original.proof.jws);
    const resigned = await signEd(redacted);
    const v = await verifyStewardReceipt(resigned, jwks);
    expect(v.errors).toEqual([]);
    expect(v.valid).toBe(true);
    // The original still verifies; redaction is a separate statement.
    expect((await verifyStewardReceipt(original, jwks)).valid).toBe(true);
  });
});

describe("bundles", () => {
  it("verifies multi-receipt bundles and flags duplicates/tamper", async () => {
    const receipts = await Promise.all(
      (["wallet_sign", "safe_multisig", "provider_action"] as const).map((k) => signEd(payload(k))),
    );
    const bundle = buildStewardReceiptBundle(receipts, { tenantId: "tenant-1" });
    expect((await verifyStewardReceiptBundle(bundle, jwks)).valid).toBe(true);
    const dup = buildStewardReceiptBundle([receipts[0], receipts[0]]);
    expect((await verifyStewardReceiptBundle(dup, jwks)).valid).toBe(false);
    const tampered = structuredClone(bundle);
    tampered.receipts[1].payload.outcome.status = "failed";
    const result = await verifyStewardReceiptBundle(tampered, jwks);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain("bundle.receipts[1]: invalid");
  });
});

describe("steward-verify-receipt CLI", () => {
  const run = async (args: string[]) => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await runVerifyReceiptCli(args, {
      stdout: (l) => out.push(l),
      stderr: (l) => err.push(l),
    });
    return { code, out: out.join("\n"), err: err.join("\n") };
  };

  it("exits 0 for valid, 1 for tampered, 2 for usage errors", async () => {
    const dir = mkdtempSync(join(tmpdir(), "steward-receipt-"));
    const receipt = await signEd(payload("safe_multisig"));
    const good = join(dir, "good.json");
    const bad = join(dir, "bad.json");
    const keys = join(dir, "jwks.json");
    writeFileSync(good, JSON.stringify(receipt));
    const tampered = structuredClone(receipt);
    tampered.payload.canonicalRequest.value = "1";
    writeFileSync(bad, JSON.stringify(tampered));
    writeFileSync(keys, JSON.stringify(jwks));

    const ok = await run(["--receipt", good, "--jwks", keys]);
    expect(ok.code).toBe(0);
    expect(ok.out).toContain("VALID safe_multisig");
    const json = await run(["--receipt", good, "--jwks", keys, "--json"]);
    expect(JSON.parse(json.out).valid).toBe(true);
    expect((await run(["--receipt", bad, "--jwks", keys])).code).toBe(1);
    expect((await run(["--receipt", good, "--jwks", keys, "--strict-quorum", "3"])).code).toBe(1);
    expect((await run(["--receipt", good, "--jwks", keys, "--strict-quorum", "2"])).code).toBe(0);
    expect((await run(["--receipt", good])).code).toBe(2);
    expect((await run(["--receipt", join(dir, "missing.json"), "--jwks", keys])).code).toBe(2);

    const bundlePath = join(dir, "bundle.json");
    writeFileSync(bundlePath, JSON.stringify(buildStewardReceiptBundle([receipt])));
    expect((await run(["--receipt", bundlePath, "--jwks", keys])).code).toBe(0);
  });
});
