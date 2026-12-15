import { describe, expect, it } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import { verifyStewardReceipt } from "@stwd/sdk";
import {
  buildSafeMultisigReceiptPayload,
  buildWalletSignReceiptPayload,
  createEd25519ReceiptSigner,
  receiptOutcomeStatus,
  receiptPublicJwk,
  signReceiptPayload,
} from "../services/receipt-builder";

const pem = generateKeyPairSync("ed25519")
  .privateKey.export({ format: "pem", type: "pkcs8" })
  .toString();

const policyDecision = {
  decision: "allow" as const,
  evaluatedAt: "2026-12-09T19:00:00.000Z",
  policyVersion: "rev-1",
  ruleIds: ["spend-cap"],
};

describe("receipt-builder", () => {
  it("builds and signs a wallet_sign receipt the SDK verifies offline", async () => {
    const signer = createEd25519ReceiptSigner(pem);
    const payload = await buildWalletSignReceiptPayload(
      {
        id: "tx-1",
        agentId: "agent-1",
        status: "broadcast",
        toAddress: "0xabc",
        value: "1000",
        data: "0xdeadbeef",
        chainId: 8453,
        txHash: "0xhash",
        executionBackend: "vault",
        createdAt: new Date("2026-12-09T19:00:01Z"),
      },
      {
        receiptId: "r-1",
        tenantId: "t-1",
        actor: { id: "agent-1", type: "agent" },
        policyDecision,
      },
    );
    expect(payload.outcome.status).toBe("outcome_unknown");
    expect(payload.canonicalRequest.dataSha256).toMatch(/^[0-9a-f]{64}$/);
    const receipt = await signReceiptPayload(payload, signer);
    const jwks = { keys: [receiptPublicJwk(pem)] };
    const result = await verifyStewardReceipt(receipt, jwks);
    expect(result.errors).toEqual([]);
    expect(result.valid).toBe(true);
    expect(result.keyId).toBe(signer.kid);
  });

  it("binds every Safe officer vote to the request digest", async () => {
    const signer = createEd25519ReceiptSigner(pem, "audit-1");
    const payload = await buildSafeMultisigReceiptPayload(
      {
        executionId: "safe-exec-1",
        safeAddress: "0xsafe",
        chainId: 1,
        safeTxHash: `0x${"1".repeat(64)}`,
        to: "0xdest",
        value: "5",
        safeNonce: 7,
        threshold: 2,
        status: "confirmed",
        txHash: "0xtx",
      },
      {
        receiptId: "r-2",
        tenantId: "t-1",
        actor: { id: "agent-1", type: "agent" },
        policyDecision: { ...policyDecision, decision: "require_approval" },
        policyRevision: "rev-1",
        officerVotes: [
          { approverId: "o1", approvedAt: "2026-12-09T19:00:02Z" },
          { approverId: "o2", approvedAt: "2026-12-09T19:00:03Z" },
        ],
      },
    );
    expect(payload.approvals.every((a) => a.requestDigest === payload.requestDigest)).toBe(true);
    const receipt = await signReceiptPayload(payload, signer);
    const result = await verifyStewardReceipt(
      receipt,
      { keys: [receiptPublicJwk(pem, "audit-1")] },
      {
        minApprovals: 2,
      },
    );
    expect(result.valid).toBe(true);
  });

  it("never maps an in-flight status to confirmed", () => {
    expect(receiptOutcomeStatus("signed")).toBe("outcome_unknown");
    expect(receiptOutcomeStatus("succeeded")).toBe("confirmed");
    expect(receiptOutcomeStatus("denied_policy")).toBe("rejected");
  });
});
