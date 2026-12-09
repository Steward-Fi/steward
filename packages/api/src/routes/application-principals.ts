/**
 * Tenant-admin management routes for application principals and proposals.
 *
 * Mount: app.route("/application-principals", applicationPrincipalRoutes)
 * Protected by `tenantAuth` in `app.ts`.
 *
 * All mutations require a human tenant admin/owner session with recent MFA.
 */

import type { ApiResponse, AppVariables } from "@stwd/shared";
import { type Context, Hono } from "hono";
import {
  ApplicationPrincipalError,
  approveApplicationProposal,
  createApplicationPrincipal,
  executeApplicationProposal,
  getTenantApplicationProposal,
  listApplicationPrincipals,
  listTenantApplicationProposals,
  rejectApplicationProposal,
  revokeApplicationPrincipal,
} from "../services/application-principals";
import { writeAuditEvent } from "../services/audit";
import { safeJsonParse, setNoStoreHeaders } from "../services/context";
import { isRecentMfaTimestamp } from "../services/recent-mfa";

export const applicationPrincipalRoutes = new Hono<{ Variables: AppVariables }>();

applicationPrincipalRoutes.use("*", async (c, next) => {
  setNoStoreHeaders(c);
  await next();
});

function requireHumanTenantAdmin(c: Context<{ Variables: AppVariables }>): boolean {
  const authType = c.get("authType");
  const role = c.get("tenantRole");
  return (
    (authType === "session-jwt" || authType === "dashboard-jwt") &&
    Boolean(c.get("userId")) &&
    (role === "owner" || role === "admin")
  );
}

function hasRecentMfa(c: Context<{ Variables: AppVariables }>, maxAgeMs = 5 * 60_000): boolean {
  return isRecentMfaTimestamp(c.get("sessionMfaVerifiedAt"), maxAgeMs);
}

function adminActorId(c: Context<{ Variables: AppVariables }>): string {
  return c.get("userId") ?? `tenant:${c.get("tenantId")}`;
}

function handlePrincipalError(c: Context<{ Variables: AppVariables }>, error: unknown) {
  if (error instanceof ApplicationPrincipalError) {
    return c.json<ApiResponse>(
      {
        ok: false,
        error: error.message,
        data: { code: error.code, ...(error.details ?? {}) },
      },
      error.status,
    );
  }
  throw error;
}

// POST /application-principals — create a new proposal-only apk_ principal
applicationPrincipalRoutes.post("/", async (c) => {
  if (!requireHumanTenantAdmin(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant admin session required" }, 403);
  }
  if (!hasRecentMfa(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Recent MFA verification required to create application principals" },
      403,
    );
  }

  const body = await safeJsonParse<{
    name?: unknown;
    allowedAgentIds?: unknown;
    allowedChainIds?: unknown;
  }>(c);
  if (!body || typeof body !== "object") {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON request body" }, 400);
  }

  const tenantId = c.get("tenantId");
  const actorId = adminActorId(c);
  try {
    const result = await createApplicationPrincipal({
      tenantId,
      name: body.name,
      allowedAgentIds: body.allowedAgentIds,
      allowedChainIds: body.allowedChainIds,
      createdBy: actorId,
    });
    await writeAuditEvent({
      tenantId,
      actorType: "user",
      actorId,
      action: "application_principal.created",
      resourceType: "application_principal",
      resourceId: result.principal.id,
      metadata: {
        name: result.principal.name,
        allowedAgentIds: result.principal.allowedAgentIds,
        allowedChainIds: result.principal.allowedChainIds,
      },
    });
    return c.json<ApiResponse>({ ok: true, data: result }, 201);
  } catch (error) {
    return handlePrincipalError(c, error);
  }
});

// GET /application-principals — list tenant application principals (never returns keyHash)
applicationPrincipalRoutes.get("/", async (c) => {
  if (!requireHumanTenantAdmin(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant admin session required" }, 403);
  }
  const principals = await listApplicationPrincipals(c.get("tenantId"));
  return c.json<ApiResponse>({ ok: true, data: { principals } });
});

// DELETE /application-principals/:principalId — revoke an application principal
applicationPrincipalRoutes.delete("/:principalId", async (c) => {
  if (!requireHumanTenantAdmin(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant admin session required" }, 403);
  }
  if (!hasRecentMfa(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Recent MFA verification required to revoke application principals" },
      403,
    );
  }

  const tenantId = c.get("tenantId");
  const principalId = c.req.param("principalId");
  const actorId = adminActorId(c);
  try {
    const revoked = await revokeApplicationPrincipal(tenantId, principalId);
    await writeAuditEvent({
      tenantId,
      actorType: "user",
      actorId,
      action: "application_principal.revoked",
      resourceType: "application_principal",
      resourceId: revoked.id,
      metadata: { status: revoked.status },
    });
    return c.json<ApiResponse>({ ok: true, data: { principal: revoked } });
  } catch (error) {
    return handlePrincipalError(c, error);
  }
});

// GET /application-principals/proposals — list tenant proposals (admin-only)
applicationPrincipalRoutes.get("/proposals", async (c) => {
  if (!requireHumanTenantAdmin(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant admin session required" }, 403);
  }
  const status = c.req.query("status") || undefined;
  const principalId = c.req.query("principalId") || undefined;
  const rawLimit = c.req.query("limit");
  const limit = rawLimit ? Number.parseInt(rawLimit, 10) : undefined;
  const proposals = await listTenantApplicationProposals(c.get("tenantId"), {
    status,
    principalId,
    limit: Number.isFinite(limit) ? limit : undefined,
  });
  return c.json<ApiResponse>({ ok: true, data: { proposals } });
});

// GET /application-principals/proposals/:proposalId — admin exact proposal read
applicationPrincipalRoutes.get("/proposals/:proposalId", async (c) => {
  if (!requireHumanTenantAdmin(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant admin session required" }, 403);
  }
  try {
    const proposal = await getTenantApplicationProposal(
      c.get("tenantId"),
      c.req.param("proposalId"),
    );
    return c.json<ApiResponse>({ ok: true, data: { proposal } });
  } catch (error) {
    return handlePrincipalError(c, error);
  }
});

// POST /application-principals/proposals/:proposalId/approve — human MFA-gated approval
applicationPrincipalRoutes.post("/proposals/:proposalId/approve", async (c) => {
  if (!requireHumanTenantAdmin(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant admin session required" }, 403);
  }
  if (!hasRecentMfa(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Recent MFA verification required to approve proposals" },
      403,
    );
  }
  const tenantId = c.get("tenantId");
  const proposalId = c.req.param("proposalId");
  const actorId = adminActorId(c);
  try {
    const proposal = await approveApplicationProposal({ tenantId, proposalId, actorId });
    await writeAuditEvent({
      tenantId,
      actorType: "user",
      actorId,
      action: "application_proposal.approved",
      resourceType: "application_proposal",
      resourceId: proposal.id,
      metadata: {
        principalId: proposal.principalId,
        agentId: proposal.agentId,
        chainId: proposal.chainId,
        proposalDigest: proposal.proposalDigest,
      },
    });
    return c.json<ApiResponse>({ ok: true, data: { proposal } });
  } catch (error) {
    return handlePrincipalError(c, error);
  }
});

// POST /application-principals/proposals/:proposalId/reject — human MFA-gated rejection
applicationPrincipalRoutes.post("/proposals/:proposalId/reject", async (c) => {
  if (!requireHumanTenantAdmin(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant admin session required" }, 403);
  }
  if (!hasRecentMfa(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Recent MFA verification required to reject proposals" },
      403,
    );
  }
  const body = await safeJsonParse<{ reason?: unknown }>(c);
  const reason = body && typeof body.reason === "string" ? body.reason : undefined;
  const tenantId = c.get("tenantId");
  const proposalId = c.req.param("proposalId");
  const actorId = adminActorId(c);
  try {
    const proposal = await rejectApplicationProposal({ tenantId, proposalId, actorId, reason });
    await writeAuditEvent({
      tenantId,
      actorType: "user",
      actorId,
      action: "application_proposal.rejected",
      resourceType: "application_proposal",
      resourceId: proposal.id,
      metadata: {
        principalId: proposal.principalId,
        agentId: proposal.agentId,
        reason: reason ?? null,
      },
    });
    return c.json<ApiResponse>({ ok: true, data: { proposal } });
  } catch (error) {
    return handlePrincipalError(c, error);
  }
});

// POST /application-principals/proposals/:proposalId/execute — human MFA-gated replay-safe execution
applicationPrincipalRoutes.post("/proposals/:proposalId/execute", async (c) => {
  if (!requireHumanTenantAdmin(c)) {
    return c.json<ApiResponse>({ ok: false, error: "Tenant admin session required" }, 403);
  }
  if (!hasRecentMfa(c)) {
    return c.json<ApiResponse>(
      { ok: false, error: "Recent MFA verification required to execute proposals" },
      403,
    );
  }

  let broadcast = true;
  let expectedDigest: string | undefined;
  const contentLength = c.req.header("content-length");
  if (contentLength !== "0") {
    const body = await safeJsonParse<{ broadcast?: unknown; proposalDigest?: unknown }>(c);
    if (body && typeof body === "object") {
      if (typeof body.broadcast === "boolean") {
        broadcast = body.broadcast;
      }
      if (typeof body.proposalDigest === "string") {
        expectedDigest = body.proposalDigest;
      }
    }
  }

  const tenantId = c.get("tenantId");
  const proposalId = c.req.param("proposalId");
  const actorId = adminActorId(c);
  const requestId = c.get("requestId") ?? `req_${Date.now()}`;

  try {
    const result = await executeApplicationProposal({
      tenantId,
      proposalId,
      actorId,
      requestId,
      broadcast,
      expectedDigest,
    });
    await writeAuditEvent({
      tenantId,
      actorType: "user",
      actorId,
      action: "application_proposal.executed",
      resourceType: "application_proposal",
      resourceId: result.proposal.id,
      metadata: {
        principalId: result.proposal.principalId,
        agentId: result.proposal.agentId,
        chainId: result.proposal.chainId,
        proposalDigest: result.proposal.proposalDigest,
        broadcast,
        txHash: result.txHash ?? null,
      },
    });
    return c.json<ApiResponse>({ ok: true, data: result });
  } catch (error) {
    if (error instanceof ApplicationPrincipalError && error.code === "EXECUTION_FAILED") {
      await writeAuditEvent({
        tenantId,
        actorType: "user",
        actorId,
        action: "application_proposal.execution_failed",
        resourceType: "application_proposal",
        resourceId: proposalId,
        metadata: { code: "EXECUTION_FAILED" },
      });
    }
    return handlePrincipalError(c, error);
  }
});
