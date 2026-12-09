/**
 * Protected signer posture lookup and immutability guards.
 *
 * Protected signer agents pin their per-chain admin contract addresses and
 * M-of-N officer approval rules at creation. Mutating endpoints that could
 * delete the signer, alter its policy/signer/quorum/key posture, mint
 * autonomous agent tokens, or export private keys fail closed with HTTP 403
 * (`PROTECTED_AGENT_IMMUTABLE`).
 */

import { agents } from "@stwd/db";
import {
  type ProtectedSignerConfig,
  type ProtectedSignerErrorCode,
  validateProtectedSignerConfig,
} from "@stwd/vault";
import { and, eq } from "drizzle-orm";
import type { Context } from "hono";
import { type ApiResponse, type AppVariables, db } from "../services/context";

export const PROTECTED_AGENT_IMMUTABLE_CODE = "PROTECTED_AGENT_IMMUTABLE" as const;

export interface ProtectedAgentPosture {
  exists: boolean;
  isProtected: boolean;
  protectedConfig: ProtectedSignerConfig | null;
  configInvalid: boolean;
}

export async function loadProtectedAgentPosture(
  tenantId: string,
  agentId: string,
): Promise<ProtectedAgentPosture> {
  const [row] = await db
    .select({
      isProtected: agents.isProtected,
      protectedConfig: agents.protectedConfig,
    })
    .from(agents)
    .where(and(eq(agents.id, agentId), eq(agents.tenantId, tenantId)))
    .limit(1);

  if (!row) {
    return { exists: false, isProtected: false, protectedConfig: null, configInvalid: false };
  }

  if (!row.isProtected) {
    return { exists: true, isProtected: false, protectedConfig: null, configInvalid: false };
  }

  const validated = validateProtectedSignerConfig(row.protectedConfig);
  if (!validated.ok) {
    return { exists: true, isProtected: true, protectedConfig: null, configInvalid: true };
  }

  return {
    exists: true,
    isProtected: true,
    protectedConfig: validated.config,
    configInvalid: false,
  };
}

export function mapProtectedSignerErrorStatus(code: ProtectedSignerErrorCode): 400 | 403 | 409 {
  switch (code) {
    case "PROTECTED_CONFIG_INVALID":
      return 400;
    case "OFFICER_DUPLICATE_APPROVAL":
    case "REVIEW_DIGEST_MISMATCH":
      return 409;
    case "PROTECTED_CHAIN_UNPINNED":
    case "PROTECTED_ADMIN_MISMATCH":
    case "OFFICER_NOT_ELIGIBLE":
    case "OFFICER_SELF_APPROVAL_FORBIDDEN":
    case "PROTECTED_MUTATION_FORBIDDEN":
      return 403;
  }
}

export async function rejectIfProtectedAgent(
  c: Context<{ Variables: AppVariables }>,
  tenantId: string,
  agentId: string,
  actionLabel: string,
): Promise<Response | null> {
  const posture = await loadProtectedAgentPosture(tenantId, agentId);
  if (!posture.isProtected) {
    return null;
  }
  return c.json<ApiResponse & { code: typeof PROTECTED_AGENT_IMMUTABLE_CODE }>(
    {
      ok: false,
      code: PROTECTED_AGENT_IMMUTABLE_CODE,
      error: `${actionLabel} is forbidden for protected signer agents`,
    },
    403,
  );
}
