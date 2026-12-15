/**
 * Institutional custody, Safe multisig, protected signer, application principal,
 * and digest-bound hosted-wallet client modules for `StewardClient`.
 *
 * Pure Web-API implementation (zero `node:*` imports) so `@stwd/sdk` runs
 * identically in browsers, Cloudflare Workers, Bun, and Node.
 */

import type {
  ApplicationPrincipalRecord,
  ApplicationPrincipalWithKey,
  ApplicationProposalRecord,
  ApproveWithAttestationInput,
  CreateApplicationPrincipalInput,
  CreateApplicationProposalInput,
  CreateProtectedAgentInput,
  CreateSafeProposalInput,
  DecimalAmountInput,
  ExecuteApplicationProposalInput,
  ExecuteApplicationProposalResult,
  ExecuteSafeProposalInput,
  HostedWalletExportInput,
  HostedWalletExportResult,
  HostedWalletSignInput,
  HostedWalletSignOptions,
  HostedWalletSignResult,
  ListApplicationProposalsOptions,
  ListSafeProposalsOptions,
  ProtectedAgentRecord,
  ProtectedApprovalResult,
  RecheckSafeReadinessResult,
  RegisterSafeAccountInput,
  RejectProtectedApprovalInput,
  RejectProtectedApprovalResult,
  SafeAccountRecord,
  SafeExecutionPayloadResult,
  SafePreflightResult,
  SafeProposalRecord,
  StepUpChallengeRequest,
  StepUpChallengeResponse,
  StepUpVerifyRequest,
  StepUpVerifyResponse,
  SubmitApplicationProposalResult,
  SubmitSafeSignatureInput,
  SubmitSafeSignatureResult,
} from "./institutional-types.ts";

/** Internal request adapter exposed by `StewardClient` to institutional sub-modules. */
export type InstitutionalRequestFn = <TSuccess>(
  path: string,
  init?: RequestInit,
) => Promise<TSuccess>;

/** JSON serializer that converts `bigint` values to base-10 strings without throwing. */
export function stringifyBigIntSafe(value: unknown): string {
  return JSON.stringify(value, (_key, item) =>
    typeof item === "bigint" ? item.toString(10) : item,
  );
}

function serializeDecimal(value: DecimalAmountInput | number): string {
  if (typeof value === "bigint") return value.toString(10);
  if (typeof value === "number") return String(value);
  return value;
}

export interface SafeMultisigClient {
  register(input: RegisterSafeAccountInput): Promise<SafeAccountRecord>;
  list(): Promise<SafeAccountRecord[]>;
  get(safeId: string): Promise<SafeAccountRecord>;
  preflight(safeId: string): Promise<SafePreflightResult>;
  refresh(safeId: string): Promise<SafePreflightResult>;
  createProposal(safeId: string, input: CreateSafeProposalInput): Promise<SafeProposalRecord>;
  listProposals(safeId: string, options?: ListSafeProposalsOptions): Promise<SafeProposalRecord[]>;
  getProposal(proposalId: string): Promise<SafeProposalRecord>;
  submitSignature(
    proposalId: string,
    input: SubmitSafeSignatureInput,
  ): Promise<SubmitSafeSignatureResult>;
  recheckReadiness(proposalId: string): Promise<RecheckSafeReadinessResult>;
  executeProposal(
    proposalId: string,
    input?: ExecuteSafeProposalInput,
  ): Promise<SafeExecutionPayloadResult>;
  cancelProposal(proposalId: string): Promise<SafeProposalRecord>;
}

export interface ProtectedSignersClient {
  createProtectedAgent(input: CreateProtectedAgentInput): Promise<ProtectedAgentRecord>;
  approveWithAttestation(
    agentId: string,
    txId: string,
    input: ApproveWithAttestationInput,
  ): Promise<ProtectedApprovalResult>;
  rejectWithReason(
    agentId: string,
    txId: string,
    input?: RejectProtectedApprovalInput,
  ): Promise<RejectProtectedApprovalResult>;
}

export interface ApplicationPrincipalsClient {
  create(input: CreateApplicationPrincipalInput): Promise<ApplicationPrincipalWithKey>;
  list(): Promise<ApplicationPrincipalRecord[]>;
  revoke(principalId: string): Promise<ApplicationPrincipalRecord>;
  createProposal(
    input: CreateApplicationProposalInput,
    appKey?: string,
  ): Promise<SubmitApplicationProposalResult>;
  getProposal(proposalId: string, appKey?: string): Promise<ApplicationProposalRecord>;
  listProposals(options?: ListApplicationProposalsOptions): Promise<ApplicationProposalRecord[]>;
  getProposalAdmin(proposalId: string): Promise<ApplicationProposalRecord>;
  approveProposal(proposalId: string): Promise<ApplicationProposalRecord>;
  rejectProposal(proposalId: string, reason?: string): Promise<ApplicationProposalRecord>;
  executeProposal(
    proposalId: string,
    input?: ExecuteApplicationProposalInput,
  ): Promise<ExecuteApplicationProposalResult>;
}

export interface HostedWalletsClient {
  createStepUpChallenge(input: StepUpChallengeRequest): Promise<StepUpChallengeResponse>;
  verifyStepUp(input: StepUpVerifyRequest): Promise<StepUpVerifyResponse>;
  signTransaction(
    input: HostedWalletSignInput,
    options?: HostedWalletSignOptions,
  ): Promise<HostedWalletSignResult>;
  exportKey(input?: HostedWalletExportInput): Promise<HostedWalletExportResult>;
}

export function createSafeMultisigClient(request: InstitutionalRequestFn): SafeMultisigClient {
  const refresh = (safeId: string): Promise<SafePreflightResult> =>
    request<SafePreflightResult>(`/safe/accounts/${encodeURIComponent(safeId)}/refresh`, {
      method: "POST",
    });

  return {
    register: (input) =>
      request<SafeAccountRecord>("/safe/accounts", {
        method: "POST",
        body: stringifyBigIntSafe(input),
      }),

    list: () => request<SafeAccountRecord[]>("/safe/accounts"),

    get: (safeId) => request<SafeAccountRecord>(`/safe/accounts/${encodeURIComponent(safeId)}`),

    preflight: refresh,
    refresh,

    createProposal: (safeId, input) => {
      const payload: Record<string, unknown> = {
        to: input.to,
        nonce: serializeDecimal(input.nonce),
        ...(input.value !== undefined ? { value: serializeDecimal(input.value) } : {}),
        ...(input.data !== undefined ? { data: input.data } : {}),
        ...(input.operation !== undefined ? { operation: input.operation } : {}),
        ...(input.safeTxGas !== undefined ? { safeTxGas: serializeDecimal(input.safeTxGas) } : {}),
        ...(input.baseGas !== undefined ? { baseGas: serializeDecimal(input.baseGas) } : {}),
        ...(input.gasPrice !== undefined ? { gasPrice: serializeDecimal(input.gasPrice) } : {}),
        ...(input.gasToken !== undefined ? { gasToken: input.gasToken } : {}),
        ...(input.refundReceiver !== undefined ? { refundReceiver: input.refundReceiver } : {}),
      };
      return request<SafeProposalRecord>(`/safe/accounts/${encodeURIComponent(safeId)}/proposals`, {
        method: "POST",
        body: stringifyBigIntSafe(payload),
      });
    },

    listProposals: (safeId, options) => {
      const params = new URLSearchParams();
      if (options?.status) params.set("status", options.status);
      const qs = params.toString();
      return request<SafeProposalRecord[]>(
        `/safe/accounts/${encodeURIComponent(safeId)}/proposals${qs ? `?${qs}` : ""}`,
      );
    },

    getProposal: (proposalId) =>
      request<SafeProposalRecord>(`/safe/proposals/${encodeURIComponent(proposalId)}`),

    submitSignature: (proposalId, input) =>
      request<SubmitSafeSignatureResult>(
        `/safe/proposals/${encodeURIComponent(proposalId)}/signatures`,
        {
          method: "POST",
          body: stringifyBigIntSafe(input),
        },
      ),

    recheckReadiness: (proposalId) =>
      request<RecheckSafeReadinessResult>(
        `/safe/proposals/${encodeURIComponent(proposalId)}/readiness`,
        {
          method: "POST",
        },
      ),

    executeProposal: (proposalId, input) =>
      request<SafeExecutionPayloadResult>(
        `/safe/proposals/${encodeURIComponent(proposalId)}/execution-payload`,
        {
          method: "POST",
          headers: input?.idempotencyKey ? { "Idempotency-Key": input.idempotencyKey } : undefined,
        },
      ),

    cancelProposal: (proposalId) =>
      request<SafeProposalRecord>(`/safe/proposals/${encodeURIComponent(proposalId)}/cancel`, {
        method: "POST",
      }),
  };
}

export function createProtectedSignersClient(
  request: InstitutionalRequestFn,
): ProtectedSignersClient {
  return {
    createProtectedAgent: (input) =>
      request<ProtectedAgentRecord>("/agents/protected", {
        method: "POST",
        body: stringifyBigIntSafe(input),
      }),

    approveWithAttestation: (agentId, txId, input) =>
      request<ProtectedApprovalResult>(
        `/vault/${encodeURIComponent(agentId)}/approve/${encodeURIComponent(txId)}`,
        {
          method: "POST",
          body: stringifyBigIntSafe(input),
        },
      ),

    rejectWithReason: (agentId, txId, input) =>
      request<RejectProtectedApprovalResult>(
        `/vault/${encodeURIComponent(agentId)}/reject/${encodeURIComponent(txId)}`,
        {
          method: "POST",
          body: input ? stringifyBigIntSafe(input) : undefined,
        },
      ),
  };
}

export function createApplicationPrincipalsClient(
  request: InstitutionalRequestFn,
): ApplicationPrincipalsClient {
  return {
    create: (input) =>
      request<ApplicationPrincipalWithKey>("/application-principals", {
        method: "POST",
        body: stringifyBigIntSafe(input),
      }),

    list: async () => {
      const data = await request<{ principals: ApplicationPrincipalRecord[] }>(
        "/application-principals",
      );
      return data.principals;
    },

    revoke: async (principalId) => {
      const data = await request<{ principal: ApplicationPrincipalRecord }>(
        `/application-principals/${encodeURIComponent(principalId)}`,
        { method: "DELETE" },
      );
      return data.principal;
    },

    createProposal: (input, appKey) => {
      const headers: Record<string, string> = {};
      if (appKey) {
        headers["X-Steward-Application-Key"] = appKey;
      }
      if (input.idempotencyKey) {
        headers["Idempotency-Key"] = input.idempotencyKey;
      }
      const payload: Record<string, unknown> = {
        agentId: input.agentId,
        chainId: input.chainId,
        to: input.to,
        value: serializeDecimal(input.value),
        ...(input.data !== undefined ? { data: input.data } : {}),
        ...(input.idempotencyKey !== undefined ? { idempotencyKey: input.idempotencyKey } : {}),
      };
      return request<SubmitApplicationProposalResult>("/application/proposals", {
        method: "POST",
        headers: Object.keys(headers).length > 0 ? headers : undefined,
        body: stringifyBigIntSafe(payload),
      });
    },

    getProposal: async (proposalId, appKey) => {
      const data = await request<{ proposal: ApplicationProposalRecord }>(
        `/application/proposals/${encodeURIComponent(proposalId)}`,
        appKey ? { headers: { "X-Steward-Application-Key": appKey } } : undefined,
      );
      return data.proposal;
    },

    listProposals: async (options) => {
      const params = new URLSearchParams();
      if (options?.status) params.set("status", options.status);
      if (options?.principalId) params.set("principalId", options.principalId);
      if (options?.limit !== undefined) params.set("limit", String(options.limit));
      const qs = params.toString();
      const data = await request<{ proposals: ApplicationProposalRecord[] }>(
        `/application-principals/proposals${qs ? `?${qs}` : ""}`,
      );
      return data.proposals;
    },

    getProposalAdmin: async (proposalId) => {
      const data = await request<{ proposal: ApplicationProposalRecord }>(
        `/application-principals/proposals/${encodeURIComponent(proposalId)}`,
      );
      return data.proposal;
    },

    approveProposal: async (proposalId) => {
      const data = await request<{ proposal: ApplicationProposalRecord }>(
        `/application-principals/proposals/${encodeURIComponent(proposalId)}/approve`,
        { method: "POST" },
      );
      return data.proposal;
    },

    rejectProposal: async (proposalId, reason) => {
      const data = await request<{ proposal: ApplicationProposalRecord }>(
        `/application-principals/proposals/${encodeURIComponent(proposalId)}/reject`,
        {
          method: "POST",
          body: reason !== undefined ? stringifyBigIntSafe({ reason }) : undefined,
        },
      );
      return data.proposal;
    },

    executeProposal: (proposalId, input) =>
      request<ExecuteApplicationProposalResult>(
        `/application-principals/proposals/${encodeURIComponent(proposalId)}/execute`,
        {
          method: "POST",
          body: input ? stringifyBigIntSafe(input) : undefined,
        },
      ),
  };
}

export function createHostedWalletsClient(request: InstitutionalRequestFn): HostedWalletsClient {
  return {
    createStepUpChallenge: (input) => {
      const payload: Record<string, unknown> = {
        action: input.action,
        ...(input.walletIndex !== undefined ? { walletIndex: input.walletIndex } : {}),
        ...(input.chainId !== undefined ? { chainId: input.chainId } : {}),
        ...(input.target !== undefined ? { target: input.target } : {}),
        ...(input.asset !== undefined ? { asset: input.asset } : {}),
        ...(input.amount !== undefined ? { amount: serializeDecimal(input.amount) } : {}),
        ...(input.data !== undefined ? { data: input.data } : {}),
        ...(input.dataHash !== undefined ? { dataHash: input.dataHash } : {}),
        ...(input.nonce !== undefined ? { nonce: input.nonce } : {}),
      };
      return request<StepUpChallengeResponse>("/user/me/wallet/step-up/challenge", {
        method: "POST",
        body: stringifyBigIntSafe(payload),
      });
    },

    verifyStepUp: (input) =>
      request<StepUpVerifyResponse>("/user/me/wallet/step-up/verify", {
        method: "POST",
        body: stringifyBigIntSafe(input),
      }),

    signTransaction: (input, options) => {
      const { stepUpToken, value, maxFeePerGas, maxPriorityFeePerGas, ...rest } = input;
      const headers: Record<string, string> = {};
      if (stepUpToken) {
        headers["X-Steward-Step-Up-Token"] = stepUpToken;
      }
      if (options?.idempotencyKey) {
        headers["Idempotency-Key"] = options.idempotencyKey;
      }
      const payload: Record<string, unknown> = {
        ...rest,
        value: serializeDecimal(value),
        ...(maxFeePerGas !== undefined ? { maxFeePerGas: serializeDecimal(maxFeePerGas) } : {}),
        ...(maxPriorityFeePerGas !== undefined
          ? { maxPriorityFeePerGas: serializeDecimal(maxPriorityFeePerGas) }
          : {}),
      };
      return request<HostedWalletSignResult>("/user/me/wallet/sign", {
        method: "POST",
        headers: Object.keys(headers).length > 0 ? headers : undefined,
        body: stringifyBigIntSafe(payload),
      });
    },

    exportKey: (input = {}) => {
      const headers: Record<string, string> = {};
      if (input.stepUpToken) {
        headers["X-Steward-Step-Up-Token"] = input.stepUpToken;
      }
      return request<HostedWalletExportResult>("/user/me/wallet/export", {
        method: "POST",
        headers: Object.keys(headers).length > 0 ? headers : undefined,
        body:
          input.walletIndex === undefined
            ? undefined
            : stringifyBigIntSafe({ walletIndex: input.walletIndex }),
      });
    },
  };
}
