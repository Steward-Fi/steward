/**
 * Application principal (`apk_`) authentication middleware.
 *
 * An application principal is a proposal-only machine credential bound to a
 * single tenant, an explicit allowlist of agent IDs, and an explicit allowlist
 * of chain IDs. It can ONLY authenticate against `/application/*` proposal
 * endpoints and never reaches vault signing, agent admin, approval, or secret
 * routes.
 *
 * Key format:
 *   apk_<base64url(tenantId)>.<principalId>.<64-hex-secret>
 *
 * Embedding the tenant lookup hint in the key lets the middleware open a
 * transaction-local tenant RLS context (`withAuthenticatedTenantDatabase`)
 * before querying `application_principals`, preserving strict `FORCE RLS`
 * isolation without introducing a new `SECURITY DEFINER` bootstrap function.
 */

import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { applicationPrincipals, getDb } from "@stwd/db";
import type { ApiResponse, ApplicationPrincipalContext, AppVariables } from "@stwd/shared";
import { and, eq } from "drizzle-orm";
import type { Context, Next } from "hono";
import {
  continueWithTenantDatabase,
  findTenant,
  tenantConfigs,
  withAuthenticatedTenantDatabase,
} from "../services/context";

export const APPLICATION_KEY_PREFIX = "apk_";

const TENANT_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;
const PRINCIPAL_ID_PATTERN = /^apr_[0-9a-f-]{8,58}$/;
const SECRET_HEX_PATTERN = /^[0-9a-f]{64}$/;

export type ParsedApplicationPrincipalKey = {
  tenantId: string;
  principalId: string;
  secret: string;
};

export function hashApplicationPrincipalKey(rawKey: string): string {
  return createHash("sha256").update(rawKey, "utf8").digest("hex");
}

export function generateApplicationPrincipalKey(
  tenantId: string,
  principalId: string,
): { rawKey: string; keyHash: string } {
  if (!TENANT_ID_PATTERN.test(tenantId)) {
    throw new Error("Invalid tenantId for application principal key");
  }
  if (!PRINCIPAL_ID_PATTERN.test(principalId)) {
    throw new Error("Invalid principalId for application principal key");
  }
  const encodedTenant = Buffer.from(tenantId, "utf8").toString("base64url");
  const secret = randomBytes(32).toString("hex");
  const rawKey = `${APPLICATION_KEY_PREFIX}${encodedTenant}.${principalId}.${secret}`;
  return { rawKey, keyHash: hashApplicationPrincipalKey(rawKey) };
}

export function parseApplicationPrincipalKey(rawKey: string): ParsedApplicationPrincipalKey | null {
  const trimmed = rawKey.trim();
  if (!trimmed.startsWith(APPLICATION_KEY_PREFIX)) return null;
  const remainder = trimmed.slice(APPLICATION_KEY_PREFIX.length);
  const parts = remainder.split(".");
  if (parts.length !== 3) return null;
  const [encodedTenant, principalId, secret] = parts;
  if (!encodedTenant || !principalId || !secret) return null;
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(encodedTenant)) return null;
  if (!PRINCIPAL_ID_PATTERN.test(principalId)) return null;
  if (!SECRET_HEX_PATTERN.test(secret)) return null;

  let tenantId: string;
  try {
    tenantId = Buffer.from(encodedTenant, "base64url").toString("utf8");
  } catch {
    return null;
  }
  if (!TENANT_ID_PATTERN.test(tenantId)) return null;
  // Reject non-canonical base64url encodings so every key has one canonical form.
  if (Buffer.from(tenantId, "utf8").toString("base64url") !== encodedTenant) return null;

  return { tenantId, principalId, secret };
}

function constantTimeHashMatches(candidateHex: string, expectedHex: string): boolean {
  if (candidateHex.length !== expectedHex.length || candidateHex.length === 0) {
    return false;
  }
  try {
    return timingSafeEqual(Buffer.from(candidateHex, "utf8"), Buffer.from(expectedHex, "utf8"));
  } catch {
    return false;
  }
}

function extractApplicationKey(c: Context<{ Variables: AppVariables }>): string | null {
  const explicitHeader = c.req.header("X-Steward-Application-Key");
  const authHeader = c.req.header("Authorization");
  const bearerToken = authHeader?.startsWith("Bearer ") ? authHeader.slice(7).trim() : null;

  if (explicitHeader && bearerToken && explicitHeader.trim() !== bearerToken) {
    return null;
  }
  const token = explicitHeader?.trim() || bearerToken;
  if (!token || !token.startsWith(APPLICATION_KEY_PREFIX)) {
    return null;
  }
  return token;
}

export async function applicationPrincipalAuth(
  c: Context<{ Variables: AppVariables }>,
  next: Next,
) {
  const rawKey = extractApplicationKey(c);
  if (!rawKey) {
    return c.json<ApiResponse>(
      { ok: false, error: "Valid apk_ application principal credential required" },
      401,
    );
  }

  const parsed = parseApplicationPrincipalKey(rawKey);
  if (!parsed) {
    return c.json<ApiResponse>(
      { ok: false, error: "Invalid application principal credential" },
      401,
    );
  }

  const headerTenant = c.req.header("X-Steward-Tenant");
  if (headerTenant && headerTenant !== parsed.tenantId) {
    return c.json<ApiResponse>(
      { ok: false, error: "Tenant header does not match application principal" },
      403,
    );
  }

  const tenant = await findTenant(parsed.tenantId);
  if (!tenant) {
    return c.json<ApiResponse>(
      { ok: false, error: "Invalid application principal credential" },
      401,
    );
  }

  const candidateHash = hashApplicationPrincipalKey(rawKey);
  const matched = await withAuthenticatedTenantDatabase(
    parsed.tenantId,
    "application-principal-lookup",
    parsed.principalId,
    async () => {
      const [row] = await getDb()
        .select()
        .from(applicationPrincipals)
        .where(
          and(
            eq(applicationPrincipals.id, parsed.principalId),
            eq(applicationPrincipals.tenantId, parsed.tenantId),
          ),
        )
        .limit(1);

      if (!row) return null;
      if (!constantTimeHashMatches(candidateHash, row.keyHash)) return null;
      if (row.status !== "active" || row.revokedAt !== null) return null;

      const principal: ApplicationPrincipalContext = {
        id: row.id,
        tenantId: row.tenantId,
        name: row.name,
        allowedAgentIds: Array.isArray(row.allowedAgentIds) ? [...row.allowedAgentIds] : [],
        allowedChainIds: Array.isArray(row.allowedChainIds) ? [...row.allowedChainIds] : [],
      };
      return principal;
    },
  );

  if (!matched) {
    return c.json<ApiResponse>(
      { ok: false, error: "Invalid or revoked application principal credential" },
      401,
    );
  }

  c.set("tenantId", matched.tenantId);
  c.set("tenant", tenant);
  c.set(
    "tenantConfig",
    tenantConfigs.get(matched.tenantId) || { id: tenant.id, name: tenant.name },
  );
  c.set("authType", "application-principal");
  c.set("applicationPrincipal", matched);

  await continueWithTenantDatabase(matched.tenantId, "application-principal", matched.id, next);
}
