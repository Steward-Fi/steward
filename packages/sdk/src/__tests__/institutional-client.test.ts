import { afterEach, describe, expect, it } from "bun:test";
import {
  type RecheckSafeReadinessResult,
  type SafeReadinessViolation,
  StewardApiError,
  StewardClient,
  type SubmitSafeSignatureResult,
  stringifyBigIntSafe,
} from "../index.ts";

interface CapturedRequest {
  url: string;
  method: string;
  headers: Headers;
  bodyText: string | null;
  bodyJson: unknown;
}

const originalFetch = globalThis.fetch;

function installMockFetch(
  handler: (req: CapturedRequest) => Response | Promise<Response>,
): CapturedRequest[] {
  const captured: CapturedRequest[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url =
      typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init?.method ?? "GET").toUpperCase();
    const headers = new Headers(init?.headers);
    const bodyText = typeof init?.body === "string" ? init.body : null;
    let bodyJson: unknown = null;
    if (bodyText !== null && bodyText.length > 0) {
      bodyJson = JSON.parse(bodyText);
    }
    const req: CapturedRequest = { url, method, headers, bodyText, bodyJson };
    captured.push(req);
    return handler(req);
  }) as typeof fetch;
  return captured;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function makeClient(
  overrides?: Partial<ConstructorParameters<typeof StewardClient>[0]>,
): StewardClient {
  return new StewardClient({
    baseUrl: "https://steward.example.com",
    bearerToken: "session-jwt-123",
    tenantId: "tenant-inst-1",
    ...overrides,
  });
}

afterEach(() => {
  globalThis.fetch = originalFetch;
});

describe("Institutional StewardClient", () => {
  describe("Safe multisig orchestrator (client.safe)", () => {
    it("registers, lists, gets, and refreshes/preflights Safe accounts", async () => {
      const account = {
        id: "11111111-1111-4111-8111-111111111111",
        tenantId: "tenant-inst-1",
        chainId: 8453,
        safeAddress: "0x1111111111111111111111111111111111111111",
        version: "1.4.1",
        threshold: 2,
        owners: [
          "0x2222222222222222222222222222222222222222",
          "0x3333333333333333333333333333333333333333",
        ],
        signerRoles: [
          {
            address: "0x2222222222222222222222222222222222222222",
            custody: "steward",
            signerKind: "kms",
            roles: ["treasury"],
          },
          {
            address: "0x3333333333333333333333333333333333333333",
            custody: "external",
            signerKind: "hardware",
            roles: ["compliance"],
            physicalSignerId: "officer-ledger-1",
          },
        ],
        policyConfig: {
          allowDelegateCall: false,
          signerIndependence: { minExternalSigners: 1, requireDistinctPhysicalSigners: true },
        },
        createdAt: "2026-12-09T00:00:00.000Z",
        updatedAt: "2026-12-09T00:00:00.000Z",
      };

      const calls = installMockFetch((req) => {
        if (req.url.endsWith("/safe/accounts") && req.method === "POST") {
          return jsonResponse({ ok: true, data: account }, 201);
        }
        if (req.url.endsWith("/safe/accounts") && req.method === "GET") {
          return jsonResponse({ ok: true, data: [account] });
        }
        if (req.url.endsWith(`/safe/accounts/${account.id}`) && req.method === "GET") {
          return jsonResponse({ ok: true, data: account });
        }
        if (req.url.endsWith(`/safe/accounts/${account.id}/refresh`) && req.method === "POST") {
          return jsonResponse({ ok: true, data: { ...account, changed: false } });
        }
        return jsonResponse({ ok: false, error: "unexpected" }, 500);
      });

      const client = makeClient();
      const created = await client.safe.register({
        chainId: 8453,
        safeAddress: account.safeAddress,
        version: "1.4.1",
        signerRoles: account.signerRoles as never,
        policyConfig: account.policyConfig,
      });
      expect(created.id).toBe(account.id);

      const list = await client.safe.list();
      expect(list).toHaveLength(1);

      const fetched = await client.safe.get(account.id);
      expect(fetched.safeAddress).toBe(account.safeAddress);

      const preflight = await client.safe.preflight(account.id);
      expect(preflight.changed).toBe(false);

      expect(calls.map((c) => `${c.method} ${new URL(c.url).pathname}`)).toEqual([
        "POST /safe/accounts",
        "GET /safe/accounts",
        `GET /safe/accounts/${account.id}`,
        `POST /safe/accounts/${account.id}/refresh`,
      ]);
      expect(calls[0]?.headers.get("Authorization")).toBe("Bearer session-jwt-123");
      expect(calls[0]?.headers.get("X-Steward-Tenant")).toBe("tenant-inst-1");
    });

    it("creates bigint-safe Safe proposals, lists by status, collects signatures, builds execution payload, and cancels", async () => {
      const safeId = "11111111-1111-4111-8111-111111111111";
      const proposalId = "22222222-2222-4222-8222-222222222222";
      const proposal = {
        id: proposalId,
        safeAccountId: safeId,
        safeTxHash: "0xabc123",
        status: "pending",
        requiredThreshold: 2,
        transaction: {
          to: "0x4444444444444444444444444444444444444444",
          value: "1000000000000000000",
          data: "0x",
          operation: 0,
          safeTxGas: "0",
          baseGas: "0",
          gasPrice: "0",
          gasToken: "0x0000000000000000000000000000000000000000",
          refundReceiver: "0x0000000000000000000000000000000000000000",
          nonce: "7",
        },
        decodedSummary: { kind: "native_transfer" },
        signatures: [],
        proposedBy: "user-1",
        executionTxHash: null,
        createdAt: "2026-12-09T00:00:00.000Z",
        updatedAt: "2026-12-09T00:00:00.000Z",
      };

      const calls = installMockFetch((req) => {
        const pathname = new URL(req.url).pathname;
        if (pathname === `/safe/accounts/${safeId}/proposals` && req.method === "POST") {
          return jsonResponse({ ok: true, data: proposal }, 201);
        }
        if (pathname === `/safe/accounts/${safeId}/proposals` && req.method === "GET") {
          return jsonResponse({ ok: true, data: [proposal] });
        }
        if (pathname === `/safe/proposals/${proposalId}` && req.method === "GET") {
          return jsonResponse({ ok: true, data: proposal });
        }
        if (pathname === `/safe/proposals/${proposalId}/signatures` && req.method === "POST") {
          return jsonResponse({
            ok: true,
            data: { ...proposal, status: "ready", readiness: { ready: true } },
          });
        }
        if (
          pathname === `/safe/proposals/${proposalId}/execution-payload` &&
          req.method === "POST"
        ) {
          return jsonResponse({
            ok: true,
            data: {
              chainId: 8453,
              to: "0x1111111111111111111111111111111111111111",
              value: "0",
              data: "0x6a761202",
              safeTxHash: "0xabc123",
              signatures: "0xdeadbeef",
              signers: ["0x2222222222222222222222222222222222222222"],
            },
          });
        }
        if (pathname === `/safe/proposals/${proposalId}/readiness` && req.method === "POST") {
          expect(req.bodyText).toBeNull();
          return jsonResponse({
            ok: true,
            data: { ...proposal, status: "ready", readiness: { ready: true } },
          });
        }
        if (pathname === `/safe/proposals/${proposalId}/cancel` && req.method === "POST") {
          return jsonResponse({ ok: true, data: { ...proposal, status: "cancelled" } });
        }
        return jsonResponse({ ok: false, error: "unexpected" }, 500);
      });

      const client = makeClient();
      const created = await client.safe.createProposal(safeId, {
        to: "0x4444444444444444444444444444444444444444",
        value: 1_000_000_000_000_000_000n,
        data: "0x",
        operation: 0,
        nonce: 7n,
      });
      expect(created.id).toBe(proposalId);
      expect(calls[0]?.bodyJson).toEqual({
        to: "0x4444444444444444444444444444444444444444",
        value: "1000000000000000000",
        data: "0x",
        operation: 0,
        nonce: "7",
      });

      const pending = await client.safe.listProposals(safeId, { status: "pending" });
      expect(pending).toHaveLength(1);
      expect(new URL(calls[1]?.url ?? "").searchParams.get("status")).toBe("pending");

      const detail = await client.safe.getProposal(proposalId);
      expect(detail.safeTxHash).toBe("0xabc123");

      const signed = await client.safe.submitSignature(proposalId, {
        owner: "0x3333333333333333333333333333333333333333",
        kind: "eip712",
        signature: "0x1234",
        source: "external",
        signerKind: "hardware",
        physicalSignerId: "officer-ledger-1",
      });
      expect(signed.readiness.ready).toBe(true);

      const execPayload = await client.safe.executeProposal(proposalId, {
        idempotencyKey: "safe-exec-1",
      });
      expect(execPayload.data).toBe("0x6a761202");
      expect(calls[4]?.headers.get("Idempotency-Key")).toBe("safe-exec-1");

      const checked = await client.safe.recheckReadiness(proposalId);
      expect(checked.readiness.ready).toBe(true);

      const cancelled = await client.safe.cancelProposal(proposalId);
      expect(cancelled.status).toBe("cancelled");
    });
    it("types signer-independence readiness violations as structured objects", async () => {
      const proposalId = "33333333-3333-4333-8333-333333333333";
      const violations: SafeReadinessViolation[] = [
        {
          code: "insufficient_external_signatures",
          message: "quorum requires at least 1 external signatures; 0 collected",
        },
        {
          code: "duplicate_physical_signer",
          message: "the same physical signer approved through two owner addresses",
          subjects: [
            "0x3333333333333333333333333333333333333333",
            "0x5555555555555555555555555555555555555555",
          ],
        },
      ];
      const proposal = {
        id: proposalId,
        safeAccountId: "11111111-1111-4111-8111-111111111111",
        safeTxHash: "0xdef456",
        status: "pending",
        requiredThreshold: 2,
        transaction: {
          to: "0x4444444444444444444444444444444444444444",
          value: "0",
          data: "0x",
          operation: 0,
          safeTxGas: "0",
          baseGas: "0",
          gasPrice: "0",
          gasToken: "0x0000000000000000000000000000000000000000",
          refundReceiver: "0x0000000000000000000000000000000000000000",
          nonce: "8",
        },
        decodedSummary: { kind: "native_transfer" },
        signatures: [],
        proposedBy: "user-1",
        executionTxHash: null,
        createdAt: "2026-12-09T00:00:00.000Z",
        updatedAt: "2026-12-09T00:00:00.000Z",
      } satisfies Omit<SubmitSafeSignatureResult, "readiness">;
      const notReady = {
        ...proposal,
        readiness: { ready: false, reason: "signer_independence", violations },
      } satisfies SubmitSafeSignatureResult & RecheckSafeReadinessResult;

      installMockFetch((req) => {
        const pathname = new URL(req.url).pathname;
        if (
          req.method === "POST" &&
          (pathname === `/safe/proposals/${proposalId}/signatures` ||
            pathname === `/safe/proposals/${proposalId}/readiness`)
        ) {
          return jsonResponse({ ok: true, data: notReady });
        }
        return jsonResponse({ ok: false, error: "unexpected" }, 500);
      });

      const client = makeClient();
      const signed: SubmitSafeSignatureResult = await client.safe.submitSignature(proposalId, {
        owner: "0x5555555555555555555555555555555555555555",
        kind: "eip712",
        signature: "0x1234",
        source: "steward",
        signerKind: "kms",
      });
      expect(signed.readiness.ready).toBe(false);
      expect(signed.readiness.reason).toBe("signer_independence");
      const signedViolations: SafeReadinessViolation[] = signed.readiness.violations ?? [];
      expect(signedViolations.map((violation) => violation.code)).toEqual([
        "insufficient_external_signatures",
        "duplicate_physical_signer",
      ]);
      expect(signedViolations[0]?.subjects).toBeUndefined();
      expect(signedViolations[1]?.subjects).toEqual([
        "0x3333333333333333333333333333333333333333",
        "0x5555555555555555555555555555555555555555",
      ]);

      const checked: RecheckSafeReadinessResult = await client.safe.recheckReadiness(proposalId);
      const checkedViolations: SafeReadinessViolation[] = checked.readiness.violations ?? [];
      expect(checkedViolations).toEqual(signedViolations);
    });
  });

  describe("Protected signers (client.protectedSigners)", () => {
    it("creates protected agents and submits attested officer approvals & rejections", async () => {
      const calls = installMockFetch((req) => {
        const pathname = new URL(req.url).pathname;
        if (pathname === "/agents/protected" && req.method === "POST") {
          return jsonResponse(
            {
              ok: true,
              data: {
                id: "treasury-mint",
                tenantId: "tenant-inst-1",
                name: "Treasury Mint Signer",
                walletAddress: "0x5555555555555555555555555555555555555555",
                isProtected: true,
                protectedConfig: {
                  pinnedAdminByChain: { "8453": "0x1111111111111111111111111111111111111111" },
                  officerUserIds: ["officer-a", "officer-b"],
                  requiredApprovals: 2,
                },
                createdAt: "2026-12-09T00:00:00.000Z",
              },
            },
            201,
          );
        }
        if (pathname === "/vault/treasury-mint/approve/tx-99" && req.method === "POST") {
          return jsonResponse({
            ok: true,
            data: {
              txId: "tx-99",
              status: "pending_approval",
              reviewDigest: "sha256:abcd",
              requiredApprovals: 2,
              approvalsRecorded: 1,
            },
          });
        }
        if (pathname === "/vault/treasury-mint/reject/tx-100" && req.method === "POST") {
          return jsonResponse({ ok: true, data: { txId: "tx-100", status: "rejected" } });
        }
        return jsonResponse({ ok: false, error: "unexpected" }, 500);
      });

      const client = makeClient();
      const agent = await client.protectedSigners.createProtectedAgent({
        id: "treasury-mint",
        name: "Treasury Mint Signer",
        protectedConfig: {
          pinnedAdminByChain: { "8453": "0x1111111111111111111111111111111111111111" },
          officerUserIds: ["officer-a", "officer-b"],
          requiredApprovals: 2,
        },
      });
      expect(agent.isProtected).toBe(true);

      const approval = await client.protectedSigners.approveWithAttestation(
        "treasury-mint",
        "tx-99",
        {
          reviewDigest: "sha256:abcd",
          manifestDigest: "sha256:ef01",
          approvalReason: "Verified mint batch against custody ledger",
        },
      );
      expect(approval.approvalsRecorded).toBe(1);
      expect(calls[1]?.bodyJson).toEqual({
        reviewDigest: "sha256:abcd",
        manifestDigest: "sha256:ef01",
        approvalReason: "Verified mint batch against custody ledger",
      });

      const rejected = await client.protectedSigners.rejectWithReason("treasury-mint", "tx-100", {
        reason: "Recipient mismatch",
        reviewDigest: "sha256:9999",
      });
      expect(rejected.status).toBe("rejected");
    });
  });

  describe("Application principals & proposals (client.applicationPrincipals)", () => {
    it("manages principals as admin and submits/reads proposals with apk_ key without conflicting Authorization header", async () => {
      const principal = {
        id: "ap_123",
        tenantId: "tenant-inst-1",
        name: "RWA Settlement Backend",
        allowedAgentIds: ["treasury-mint"],
        allowedChainIds: [8453],
        status: "active",
        createdBy: "admin-1",
        createdAt: "2026-12-09T00:00:00.000Z",
        revokedAt: null,
      };
      const proposal = {
        id: "prop_1",
        tenantId: "tenant-inst-1",
        principalId: "ap_123",
        agentId: "treasury-mint",
        chainId: 8453,
        to: "0x6666666666666666666666666666666666666666",
        value: "250000000000000000",
        data: "0x",
        idempotencyKey: "idem-prop-1",
        proposalDigest: "digest-1",
        status: "pending",
        txId: null,
        txHash: null,
        approvedBy: null,
        approvedAt: null,
        rejectedBy: null,
        rejectedAt: null,
        rejectionReason: null,
        executedBy: null,
        executedAt: null,
        createdAt: "2026-12-09T00:00:00.000Z",
        updatedAt: "2026-12-09T00:00:00.000Z",
      };

      const calls = installMockFetch((req) => {
        const pathname = new URL(req.url).pathname;
        if (pathname === "/application-principals" && req.method === "POST") {
          return jsonResponse(
            { ok: true, data: { principal, apiKey: "apk_hint.ap_123.deadbeef" } },
            201,
          );
        }
        if (pathname === "/application-principals" && req.method === "GET") {
          return jsonResponse({ ok: true, data: { principals: [principal] } });
        }
        if (pathname === "/application/proposals" && req.method === "POST") {
          return jsonResponse({ ok: true, data: { proposal, idempotentReplay: false } }, 201);
        }
        if (pathname === "/application/proposals/prop_1" && req.method === "GET") {
          return jsonResponse({ ok: true, data: { proposal } });
        }
        if (pathname === "/application-principals/proposals" && req.method === "GET") {
          return jsonResponse({ ok: true, data: { proposals: [proposal] } });
        }
        if (
          pathname === "/application-principals/proposals/prop_1/approve" &&
          req.method === "POST"
        ) {
          return jsonResponse({
            ok: true,
            data: { proposal: { ...proposal, status: "approved" } },
          });
        }
        if (
          pathname === "/application-principals/proposals/prop_1/execute" &&
          req.method === "POST"
        ) {
          return jsonResponse({
            ok: true,
            data: { proposal: { ...proposal, status: "executed" }, txHash: "0xtxhash" },
          });
        }
        if (pathname === "/application-principals/ap_123" && req.method === "DELETE") {
          return jsonResponse({
            ok: true,
            data: { principal: { ...principal, status: "revoked" } },
          });
        }
        return jsonResponse({ ok: false, error: "unexpected" }, 500);
      });

      const client = makeClient();
      const created = await client.applicationPrincipals.create({
        name: "RWA Settlement Backend",
        allowedAgentIds: ["treasury-mint"],
        allowedChainIds: [8453],
      });
      expect(created.apiKey).toBe("apk_hint.ap_123.deadbeef");

      const listed = await client.applicationPrincipals.list();
      expect(listed).toHaveLength(1);

      const submitted = await client.applicationPrincipals.createProposal(
        {
          agentId: "treasury-mint",
          chainId: 8453,
          to: "0x6666666666666666666666666666666666666666",
          value: 250_000_000_000_000_000n,
          data: "0x",
          idempotencyKey: "idem-prop-1",
        },
        created.apiKey,
      );
      expect(submitted.idempotentReplay).toBe(false);
      // Machine apk_ request MUST send X-Steward-Application-Key and MUST NOT attach conflicting admin Bearer token
      expect(calls[2]?.headers.get("X-Steward-Application-Key")).toBe("apk_hint.ap_123.deadbeef");
      expect(calls[2]?.headers.get("Authorization")).toBeNull();
      expect(calls[2]?.headers.get("Idempotency-Key")).toBe("idem-prop-1");
      expect(calls[2]?.bodyJson).toMatchObject({ value: "250000000000000000" });

      const machineRead = await client.applicationPrincipals.getProposal("prop_1", created.apiKey);
      expect(machineRead.proposalDigest).toBe("digest-1");
      expect(calls[3]?.headers.get("X-Steward-Application-Key")).toBe("apk_hint.ap_123.deadbeef");
      expect(calls[3]?.headers.get("Authorization")).toBeNull();

      const adminList = await client.applicationPrincipals.listProposals({
        status: "pending",
        principalId: "ap_123",
        limit: 25,
      });
      expect(adminList).toHaveLength(1);
      const listUrl = new URL(calls[4]?.url ?? "");
      expect(listUrl.searchParams.get("status")).toBe("pending");
      expect(listUrl.searchParams.get("principalId")).toBe("ap_123");
      expect(listUrl.searchParams.get("limit")).toBe("25");

      const approved = await client.applicationPrincipals.approveProposal("prop_1");
      expect(approved.status).toBe("approved");

      const executed = await client.applicationPrincipals.executeProposal("prop_1", {
        broadcast: true,
        proposalDigest: "digest-1",
      });
      expect(executed.txHash).toBe("0xtxhash");

      const revoked = await client.applicationPrincipals.revoke("ap_123");
      expect(revoked.status).toBe("revoked");
    });
  });

  describe("Institutional hosted wallets & digest-bound step-up (client.hostedWallets)", () => {
    it("runs WebAuthn step-up challenge/verify and attaches X-Steward-Step-Up-Token on sign and export", async () => {
      const calls = installMockFetch((req) => {
        const pathname = new URL(req.url).pathname;
        if (pathname === "/user/me/wallet/step-up/challenge" && req.method === "POST") {
          return jsonResponse({
            ok: true,
            data: {
              challengeId: "chal-1",
              challenge: "base64url-challenge",
              actionDigest: "sha256-action-digest",
              rpId: "steward.example.com",
              timeout: 120000,
              userVerification: "required",
              allowCredentials: [{ id: "cred-1", type: "public-key" }],
              expiresAt: "2026-12-09T00:02:00.000Z",
            },
          });
        }
        if (pathname === "/user/me/wallet/step-up/verify" && req.method === "POST") {
          return jsonResponse({
            ok: true,
            data: {
              stepUpToken: "stepup-tok-xyz",
              actionDigest: "sha256-action-digest",
              expiresAt: "2026-12-09T00:01:00.000Z",
            },
          });
        }
        if (pathname === "/user/me/wallet/sign" && req.method === "POST") {
          return jsonResponse({ ok: true, data: { txHash: "0xsigned" } });
        }
        if (pathname === "/user/me/wallet/export" && req.method === "POST") {
          return jsonResponse({
            ok: true,
            data: {
              privateKey: "0xpriv",
              address: "0x7777777777777777777777777777777777777777",
              chainFamily: "evm",
            },
          });
        }
        return jsonResponse({ ok: false, error: "unexpected" }, 500);
      });

      const client = makeClient();
      const challenge = await client.hostedWallets.createStepUpChallenge({
        action: "sign_transaction",
        chainId: 8453,
        target: "0x8888888888888888888888888888888888888888",
        amount: 500_000_000_000_000_000n,
        data: "0x",
      });
      expect(challenge.challengeId).toBe("chal-1");
      expect(calls[0]?.bodyJson).toMatchObject({ amount: "500000000000000000" });

      const verified = await client.hostedWallets.verifyStepUp({
        challengeId: challenge.challengeId,
        response: { id: "cred-1", response: { authenticatorData: "abc" } },
      });
      expect(verified.stepUpToken).toBe("stepup-tok-xyz");

      const signed = await client.hostedWallets.signTransaction(
        {
          to: "0x8888888888888888888888888888888888888888",
          value: 500_000_000_000_000_000n,
          chainId: 8453,
          executionRef: "order-42",
          stepUpToken: verified.stepUpToken,
          maxFeePerGas: 30_000_000_000n,
          txType: "eip1559",
        },
        { idempotencyKey: "wallet-sign-42" },
      );
      expect(signed).toEqual({ txHash: "0xsigned" });
      expect(calls[2]?.headers.get("X-Steward-Step-Up-Token")).toBe("stepup-tok-xyz");
      expect(calls[2]?.headers.get("Idempotency-Key")).toBe("wallet-sign-42");
      expect(calls[2]?.bodyJson).toEqual({
        to: "0x8888888888888888888888888888888888888888",
        value: "500000000000000000",
        chainId: 8453,
        executionRef: "order-42",
        maxFeePerGas: "30000000000",
        txType: "eip1559",
      });

      const exported = await client.hostedWallets.exportKey({
        walletIndex: 0,
        stepUpToken: "stepup-export-tok",
      });
      expect(exported.address).toBe("0x7777777777777777777777777777777777777777");
      expect(calls[3]?.headers.get("X-Steward-Step-Up-Token")).toBe("stepup-export-tok");
      expect(calls[3]?.bodyJson).toEqual({ walletIndex: 0 });
    });
  });

  describe("Governed signing extensions (executionRef, EIP-1559, typed-data, errors)", () => {
    it("supports executionRef and bigint-safe fields across signTransaction, signTypedData, and signMessage", async () => {
      const calls = installMockFetch((req) => {
        const pathname = new URL(req.url).pathname;
        if (pathname.endsWith("/sign")) {
          return jsonResponse({ ok: true, data: { txHash: "0xtx1" } });
        }
        if (pathname.endsWith("/sign-typed-data")) {
          return jsonResponse({ ok: true, data: { signature: "0xsig712" } });
        }
        if (pathname.endsWith("/sign-message")) {
          return jsonResponse({ ok: true, data: { signature: "0xsig191" } });
        }
        return jsonResponse({ ok: false, error: "unexpected" }, 500);
      });

      const client = makeClient();
      await client.signTransaction(
        "agent-1",
        {
          to: "0x1111111111111111111111111111111111111111",
          value: "1000",
          chainId: 8453,
          executionRef: "settlement-101",
          maxFeePerGas: 20_000_000_000n,
          maxPriorityFeePerGas: 1_000_000_000n,
          txType: "eip1559",
        },
        { idempotencyKey: "idem-tx-101" },
      );
      expect(calls[0]?.headers.get("Idempotency-Key")).toBe("idem-tx-101");
      expect(calls[0]?.bodyJson).toMatchObject({
        executionRef: "settlement-101",
        maxFeePerGas: "20000000000",
        maxPriorityFeePerGas: "1000000000",
        txType: "eip1559",
      });

      await client.signTypedData("agent-1", {
        domain: { name: "Safe", version: "1.4.1" },
        types: { SafeTx: [{ name: "value", type: "uint256" }] },
        primaryType: "SafeTx",
        message: { value: 9_000_000_000_000_000_000n },
        chainId: 8453,
        executionRef: "typed-101",
      });
      expect(calls[1]?.bodyJson).toEqual({
        domain: { name: "Safe", version: "1.4.1", chainId: 8453 },
        types: { SafeTx: [{ name: "value", type: "uint256" }] },
        primaryType: "SafeTx",
        value: { value: "9000000000000000000" },
        chainId: 8453,
        executionRef: "typed-101",
      });

      await client.signMessage("agent-1", "attestation payload", { executionRef: "msg-101" });
      expect(calls[2]?.bodyJson).toEqual({
        message: "attestation payload",
        executionRef: "msg-101",
      });
    });

    it("surfaces structured StewardApiError details and rejects mismatched typed-data chainId", async () => {
      installMockFetch(() =>
        jsonResponse(
          {
            ok: false,
            error: "Step-up assertion required",
            data: { code: "step_up_required", actionDigest: "sha256-digest" },
          },
          403,
        ),
      );

      const client = makeClient();
      await expect(
        client.hostedWallets.signTransaction({
          to: "0x8888888888888888888888888888888888888888",
          value: "1000",
        }),
      ).rejects.toMatchObject({
        name: "StewardApiError",
        status: 403,
        message: "Step-up assertion required",
        data: { code: "step_up_required", actionDigest: "sha256-digest" },
      });

      await expect(
        client.signTypedData("agent-1", {
          domain: { name: "Safe", chainId: 1 },
          types: { SafeTx: [{ name: "nonce", type: "uint256" }] },
          primaryType: "SafeTx",
          message: { nonce: 1 },
          chainId: 8453,
        }),
      ).rejects.toBeInstanceOf(StewardApiError);

      expect(stringifyBigIntSafe({ a: 42n, nested: [1n, "x"] })).toBe(
        '{"a":"42","nested":["1","x"]}',
      );
    });
  });
});
