/**
 * delegations.ts — /v2/delegations hierarchical delegation chain routes.
 *
 * Authority model:
 *  - Tenant-level principals (owner/admin session, tenant API key) may create
 *    root grants and manage any grant in the tenant.
 *  - An agent token may act only on grants whose granteeId is its own agent id:
 *    sub-delegate (child grants, still attenuated), reserve budget, and settle
 *    or release its own reservations. It may revoke grants it issued
 *    (grantorType "agent" and grantorId equal to its id) or that sit below a
 *    grant it holds. Everything else returns
 *    the same 404 as a missing id, so agents cannot probe foreign grants.
 *  - Other sessions (member/guest) are rejected.
 */

import { DelegationError, redactedThrownDiagnostics } from "@stwd/shared";
import type { Context } from "hono";
import { Hono } from "hono";
import {
  type ApiResponse,
  type AppVariables,
  safeJsonParse,
  setNoStoreHeaders,
} from "../services/context";
import {
  type DelegationActor,
  delegationChainService,
  isDelegationUuid,
} from "../services/delegation-chains";

export const delegationRoutes = new Hono<{ Variables: AppVariables }>();

delegationRoutes.use("*", async (c, next) => {
  setNoStoreHeaders(c);
  await next();
});

type RouteContext = Context<{ Variables: AppVariables }>;

type Principal =
  | { kind: "tenant"; actor: DelegationActor }
  | { kind: "agent"; agentId: string; actor: DelegationActor };

class RouteDenied extends Error {}

function principal(c: RouteContext): Principal {
  const tenantId = c.get("tenantId");
  const requestId = c.get("requestId") ?? null;
  const authType = c.get("authType");
  if (authType === "agent-token") {
    const agentId = c.get("agentScope");
    if (!agentId) throw new RouteDenied();
    return {
      kind: "agent",
      agentId,
      actor: { tenantId, actorType: "agent", actorId: agentId, requestId },
    };
  }
  if (authType === "api-key") {
    return {
      kind: "tenant",
      actor: { tenantId, actorType: "api-key", actorId: "api-key", requestId },
    };
  }
  const role = c.get("tenantRole");
  const userId = c.get("userId");
  if ((authType === "session-jwt" || authType === "dashboard-jwt") && userId) {
    if (role === "owner" || role === "admin") {
      return { kind: "tenant", actor: { tenantId, actorType: "user", actorId: userId, requestId } };
    }
  }
  throw new RouteDenied();
}

const notFound = () => new DelegationError("not_found", "grant not found");

function fail(c: RouteContext, error: unknown) {
  if (error instanceof RouteDenied) {
    return c.json<ApiResponse>({ ok: false, error: "Forbidden" }, 403);
  }
  if (error instanceof DelegationError) {
    const status =
      error.code === "not_found"
        ? 404
        : error.code === "delegation_forbidden"
          ? 403
          : error.code === "budget_exceeded" || error.code === "conflict"
            ? 409
            : 400;
    return c.json<ApiResponse>(
      { ok: false, error: error.message, code: error.code } as ApiResponse,
      status,
    );
  }
  console.error("[delegations] request failed", redactedThrownDiagnostics(error));
  return c.json<ApiResponse>({ ok: false, error: "Internal error" }, 500);
}

delegationRoutes.post("/", async (c) => {
  const body = await safeJsonParse<Record<string, unknown>>(c);
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON body" }, 400);
  }
  try {
    const who = principal(c);
    const parentGrantId =
      typeof body.parentGrantId === "string" ? body.parentGrantId : (body.parentGrantId ?? null);
    if (who.kind === "agent" && parentGrantId === null) throw new RouteDenied();
    const data = await delegationChainService.createDelegationGrant(
      who.actor,
      {
        parentGrantId: parentGrantId as string | null,
        granteeId: body.granteeId as string,
        beneficiaryId: body.beneficiaryId as string | undefined,
        resourceScope: body.resourceScope,
        budgetLimitAtomic: body.budgetLimitAtomic as string | null | undefined,
        canDelegate: body.canDelegate === true,
        maxDepth: body.maxDepth as number | undefined,
        approvalRequired: body.approvalRequired === true,
        approvalQuorum: body.approvalQuorum as number | undefined,
        reason: body.reason as string | null | undefined,
        expiresAt: body.expiresAt as string | null | undefined,
      },
      (parent) => {
        if (who.kind === "agent" && parent.granteeId !== who.agentId) throw notFound();
      },
    );
    return c.json({ ok: true, data }, 201);
  } catch (error) {
    return fail(c, error);
  }
});

delegationRoutes.get("/", async (c) => {
  try {
    const who = principal(c);
    const query = c.req.query();
    const limit = query.limit ? Number(query.limit) : undefined;
    const data = await delegationChainService.listDelegationGrants(c.get("tenantId"), {
      granteeId: who.kind === "agent" ? who.agentId : query.granteeId,
      beneficiaryId: query.beneficiaryId,
      status: query.status,
      parentGrantId: query.parentGrantId,
      limit: Number.isSafeInteger(limit) ? limit : undefined,
    });
    return c.json({ ok: true, data });
  } catch (error) {
    return fail(c, error);
  }
});

delegationRoutes.post("/reservations/:reservationId/settle", async (c) => {
  try {
    const who = principal(c);
    const data = await delegationChainService.settleDelegationBudget(
      who.actor,
      c.req.param("reservationId"),
      (leaf) => {
        if (who.kind === "agent" && leaf.granteeId !== who.agentId) {
          throw new DelegationError("not_found", "reservation not found");
        }
      },
    );
    return c.json({ ok: true, data });
  } catch (error) {
    return fail(c, error);
  }
});

delegationRoutes.post("/reservations/:reservationId/release", async (c) => {
  try {
    const who = principal(c);
    const data = await delegationChainService.releaseDelegationBudget(
      who.actor,
      c.req.param("reservationId"),
      (leaf) => {
        if (who.kind === "agent" && leaf.granteeId !== who.agentId) {
          throw new DelegationError("not_found", "reservation not found");
        }
      },
    );
    return c.json({ ok: true, data });
  } catch (error) {
    return fail(c, error);
  }
});

delegationRoutes.get("/:id", async (c) => {
  try {
    const who = principal(c);
    const id = c.req.param("id");
    if (!isDelegationUuid(id)) throw notFound();
    const grant = await delegationChainService.getDelegationGrant(c.get("tenantId"), id);
    if (who.kind === "agent" && grant.granteeId !== who.agentId) throw notFound();
    let effective = null;
    let chainError: string | null = null;
    try {
      effective = await delegationChainService.resolveEffectiveDelegation(c.get("tenantId"), id);
    } catch (error) {
      if (!(error instanceof DelegationError)) throw error;
      chainError = error.code;
    }
    return c.json({
      ok: true,
      data: {
        grant: delegationChainService.serializeGrant(grant),
        effective,
        valid: effective !== null,
        invalidReason: chainError,
      },
    });
  } catch (error) {
    return fail(c, error);
  }
});

delegationRoutes.post("/:id/revoke", async (c) => {
  const body = (await safeJsonParse<Record<string, unknown>>(c)) ?? {};
  try {
    const who = principal(c);
    const data = await delegationChainService.revokeDelegationGrant(
      who.actor,
      c.req.param("id"),
      typeof body.reason === "string" ? body.reason : null,
      (target, tree) => {
        if (who.kind !== "agent") return;
        // Direct issuer: the id is compared only together with its principal
        // type, so an agent whose id equals "api-key" or a user id does not
        // inherit grants issued by that principal.
        if (target.grantorType === "agent" && target.grantorId === who.agentId) return;
        // Allowed when the agent holds a strict ancestor of the target.
        let cursor = target.parentGrantId;
        let hops = 0;
        while (cursor && hops++ <= 8) {
          const row = tree.get(cursor);
          if (!row) break;
          if (row.granteeId === who.agentId && row.status === "active") return;
          cursor = row.parentGrantId;
        }
        throw notFound();
      },
    );
    return c.json({ ok: true, data });
  } catch (error) {
    return fail(c, error);
  }
});

delegationRoutes.post("/:id/reserve", async (c) => {
  const body = await safeJsonParse<Record<string, unknown>>(c);
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return c.json<ApiResponse>({ ok: false, error: "Invalid JSON body" }, 400);
  }
  try {
    const who = principal(c);
    const { reservation, replayed } = await delegationChainService.reserveDelegationBudget(
      who.actor,
      c.req.param("id"),
      {
        amountAtomic: body.amountAtomic as string,
        executionRef: body.executionRef as string,
        expiresAt: body.expiresAt as string | null | undefined,
      },
      (leaf) => {
        if (who.kind === "agent" && leaf.granteeId !== who.agentId) throw notFound();
      },
    );
    return c.json({ ok: true, data: reservation, replayed }, replayed ? 200 : 201);
  } catch (error) {
    return fail(c, error);
  }
});
