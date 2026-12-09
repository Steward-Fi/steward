import {
  getIdentityDiscoveryBaseUrl,
  getIdentityJwks,
  getIdentityJwtConfig,
  getIdentityJwtIssuer,
  IdentityJwtConfigurationError,
  isAsymmetricIdentityJwtConfigured,
} from "@stwd/auth";
import { getDb, tenants } from "@stwd/db";
import { eq } from "drizzle-orm";
import { type Context, Hono } from "hono";

const IDENTITY_DISCOVERY_UNAVAILABLE = "Identity discovery unavailable";

function tenantIdentityIssuer(baseUrl: string, tenantId: string): string {
  return `${baseUrl}/tenants/${encodeURIComponent(tenantId)}`;
}

function isValidDiscoveryTenantId(value: string): boolean {
  return /^[a-zA-Z0-9_\-.:]{1,64}$/.test(value);
}

function discoveryMetadata(requestUrl: string, tenantId?: string) {
  const baseUrl = getIdentityDiscoveryBaseUrl(requestUrl);
  const issuer = tenantId ? tenantIdentityIssuer(baseUrl, tenantId) : getIdentityJwtIssuer(baseUrl);
  const jwksUri = tenantId
    ? `${baseUrl}/tenants/${encodeURIComponent(tenantId)}/.well-known/jwks.json`
    : `${baseUrl}/.well-known/jwks.json`;

  return {
    issuer,
    jwks_uri: jwksUri,
    id_token_signing_alg_values_supported: isAsymmetricIdentityJwtConfigured()
      ? ["RS256", "ES256"]
      : ["HS256"],
    authorization_endpoint: `${baseUrl}/auth/oidc/authorize`,
    token_endpoint: `${baseUrl}/auth/oidc/token`,
    response_types_supported: ["code", "id_token"],
    grant_types_supported: ["authorization_code"],
    // S256 only: "plain" PKCE is deliberately never advertised or accepted.
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    scopes_supported: ["openid", "email", "profile"],
    subject_types_supported: ["public"],
    claims_supported: [
      "sub",
      "aud",
      "iss",
      "exp",
      "iat",
      "nonce",
      "auth_time",
      "amr",
      "tenant_id",
      "userId",
      "tenantId",
      "email",
      "emailVerified",
      "name",
      "image",
      "walletAddress",
      "walletChain",
      "linkedAccounts",
      "customMetadata",
    ],
    ...(tenantId ? { tenant_id: tenantId } : {}),
  };
}

export const identityDiscoveryRoutes = new Hono();

async function jwksResponse(c: Context) {
  try {
    const jwks = await getIdentityJwks();
    c.header("Cache-Control", "public, max-age=300");
    return c.json(jwks);
  } catch (error) {
    if (error instanceof IdentityJwtConfigurationError) {
      return c.json({ ok: false, error: IDENTITY_DISCOVERY_UNAVAILABLE }, 503);
    }
    throw error;
  }
}

async function tenantExists(tenantId: string): Promise<boolean> {
  const [row] = await getDb()
    .select({ id: tenants.id })
    .from(tenants)
    .where(eq(tenants.id, tenantId))
    .limit(1);
  return Boolean(row);
}

identityDiscoveryRoutes.get("/.well-known/jwks.json", (c) => jwksResponse(c));

identityDiscoveryRoutes.get("/.well-known/openid-configuration", async (c) => {
  c.header("Cache-Control", "public, max-age=300");
  try {
    const config = await getIdentityJwtConfig(getIdentityDiscoveryBaseUrl(c.req.url));
    return c.json({
      ...discoveryMetadata(c.req.url),
      id_token_signing_alg_values_supported: config ? [config.alg] : ["RS256", "ES256"],
    });
  } catch (error) {
    if (error instanceof IdentityJwtConfigurationError) {
      return c.json({ ok: false, error: IDENTITY_DISCOVERY_UNAVAILABLE }, 503);
    }
    throw error;
  }
});

identityDiscoveryRoutes.get("/tenants/:tenantId/.well-known/jwks.json", async (c) => {
  const tenantId = c.req.param("tenantId");
  if (!isValidDiscoveryTenantId(tenantId)) {
    return c.json({ ok: false, error: "Invalid tenant id" }, 400);
  }
  if (!(await tenantExists(tenantId))) {
    return c.json({ ok: false, error: "Tenant not found" }, 404);
  }
  return jwksResponse(c);
});

identityDiscoveryRoutes.get("/tenants/:tenantId/.well-known/openid-configuration", async (c) => {
  const tenantId = c.req.param("tenantId");
  if (!isValidDiscoveryTenantId(tenantId)) {
    return c.json({ ok: false, error: "Invalid tenant id" }, 400);
  }
  if (!(await tenantExists(tenantId))) {
    return c.json({ ok: false, error: "Tenant not found" }, 404);
  }
  c.header("Cache-Control", "public, max-age=300");
  try {
    const config = await getIdentityJwtConfig(getIdentityDiscoveryBaseUrl(c.req.url));
    return c.json({
      ...discoveryMetadata(c.req.url, tenantId),
      id_token_signing_alg_values_supported: config ? [config.alg] : ["RS256", "ES256"],
    });
  } catch (error) {
    if (error instanceof IdentityJwtConfigurationError) {
      return c.json({ ok: false, error: IDENTITY_DISCOVERY_UNAVAILABLE }, 503);
    }
    throw error;
  }
});
