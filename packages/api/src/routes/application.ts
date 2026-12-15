/**
 * Proposal-only machine routes for `apk_` application principals.
 *
 * Mount: app.route("/application", applicationRoutes)
 * Protected strictly by `applicationPrincipalAuth` in `app.ts`.
 *
 * Deliberately exposes ONLY:
 * - POST /application/proposals (idempotent submit)
 * - GET  /application/proposals/:proposalId (non-enumerating exact-record read)
 *
 * No list endpoint, no signing endpoint, no approval endpoint, no vault readback.
 */

import type { ApiResponse, AppVariables } from "@stwd/shared";
import { type Context, Hono } from "hono";
import {
  ApplicationPrincipalError,
  getApplicationProposalForPrincipal,
  submitApplicationProposal,
} from "../services/application-principals";
import { writeAuditEvent } from "../services/audit";
import { safeJsonParse, setNoStoreHeaders } from "../services/context";

export const applicationRoutes = new Hono<{ Variables: AppVariables }>();

applicationRoutes.use("*", async (c, next) => {
  setNoStoreHeaders(c);
  await next();
});

function handleApplicationError(c: Context<{ Variables: AppVariables }>, error: unknown) {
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

// POST /application/proposals — idempotent transaction proposal submission
applicationRoutes.post("/proposals", async (c) => {
  const principal = c.get("applicationPrincipal");
  if (!principal) {
    return c.json<ApiResponse>({ ok: false, error: "Application principal context missing" }, 401);
  }

  const body = await safeJsonParse<{
    agentId?: unknown;
    chainId?: unknown;
    to?: unknown;
    value?: unknown;
    data?: unknown;
    idempotencyKey?: unknown;
  }>(c);
  if (!body || typeof body !== "object") {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON request body" }, 400);
  }

  const headerIdempotencyKey = c.req.header("Idempotency-Key");
  if (
    headerIdempotencyKey &&
    typeof body.idempotencyKey === "string" &&
    headerIdempotencyKey.trim() !== body.idempotencyKey.trim()
  ) {
    return c.json<ApiResponse>(
      { ok: false, error: "Idempotency-Key header does not match body idempotencyKey" },
      400,
    );
  }
  const idempotencyKey = headerIdempotencyKey ?? body.idempotencyKey;

  try {
    const result = await submitApplicationProposal(principal, {
      agentId: body.agentId,
      chainId: body.chainId,
      to: body.to,
      value: body.value,
      data: body.data,
      idempotencyKey,
    });
    if (result.created) {
      await writeAuditEvent({
        tenantId: principal.tenantId,
        actorType: "api-key",
        actorId: principal.id,
        action: "application_proposal.submitted",
        resourceType: "application_proposal",
        resourceId: result.proposal.id,
        metadata: {
          principalType: "application_principal",
          agentId: result.proposal.agentId,
          chainId: result.proposal.chainId,
          to: result.proposal.to,
          proposalDigest: result.proposal.proposalDigest,
        },
      });
    }
    return c.json<ApiResponse>(
      { ok: true, data: { proposal: result.proposal, idempotentReplay: !result.created } },
      result.created ? 201 : 200,
    );
  } catch (error) {
    return handleApplicationError(c, error);
  }
});

// GET /application/proposals/:proposalId — non-enumerating exact-record status read
applicationRoutes.get("/proposals/:proposalId", async (c) => {
  const principal = c.get("applicationPrincipal");
  if (!principal) {
    return c.json<ApiResponse>({ ok: false, error: "Application principal context missing" }, 401);
  }

  try {
    const proposal = await getApplicationProposalForPrincipal(principal, c.req.param("proposalId"));
    return c.json<ApiResponse>({ ok: true, data: { proposal } });
  } catch (error) {
    return handleApplicationError(c, error);
  }
});
