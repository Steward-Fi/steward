import { describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const apiRoot = join(import.meta.dir, "..");
const platformSource = readFileSync(join(apiRoot, "routes", "platform.ts"), "utf8");
const sessionLockSource = readFileSync(join(apiRoot, "services", "session-lock.ts"), "utf8");
const tenantRoutesSource = readFileSync(join(apiRoot, "routes", "tenants.ts"), "utf8");
const platformAuthSource = readFileSync(
  join(apiRoot, "..", "..", "auth", "src", "platform.ts"),
  "utf8",
);
const rlsMigrationSource = readFileSync(
  join(apiRoot, "..", "..", "db", "drizzle", "0111_tenant_rls_policy_install.sql"),
  "utf8",
);
const personalLifecycleMigrationSource = readFileSync(
  join(apiRoot, "..", "..", "db", "drizzle", "0123_personal_lifecycle_invariants.sql"),
  "utf8",
);
function expectBefore(first: string, second: string) {
  const firstIndex = platformSource.indexOf(first);
  const secondIndex = platformSource.indexOf(second, firstIndex);
  expect(firstIndex).toBeGreaterThanOrEqual(0);
  expect(secondIndex).toBeGreaterThanOrEqual(0);
  expect(firstIndex).toBeLessThan(secondIndex);
}

describe("platform security hardening", () => {
  it("marks platform responses as non-cacheable because many contain credentials or identity state", () => {
    expect(platformSource).toContain("setNoStoreHeaders");
    const authMiddleware = platformSource.indexOf('platform.use("*", platformAuthMiddleware())');
    const noStoreMiddleware = platformSource.indexOf(
      'platform.use("*", async (c, next)',
      authMiddleware,
    );
    const readWriteGuard = platformSource.indexOf("function requirePlatformRouteScope");
    expect(authMiddleware).toBeGreaterThanOrEqual(0);
    expect(noStoreMiddleware).toBeGreaterThan(authMiddleware);
    expect(noStoreMiddleware).toBeLessThan(readWriteGuard);
    expect(platformSource.indexOf("setNoStoreHeaders(c)", noStoreMiddleware)).toBeGreaterThan(
      noStoreMiddleware,
    );
  });

  it("requires explicit scoped platform keys for platform write routes", () => {
    expect(platformAuthSource).toContain("STEWARD_PLATFORM_KEY_SCOPES");
    expect(platformAuthSource).toContain('c.set("platformScopes"');
    expect(platformAuthSource).toContain("hasPlatformScope");

    const platformWriteGuard = platformSource.indexOf(
      '!hasPlatformScope(scopes, "platform:write")',
    );
    expect(platformWriteGuard).toBeGreaterThanOrEqual(0);
    expect(platformWriteGuard).toBeLessThan(platformSource.indexOf('platform.post("/tenants"'));

    const tenantCreateStart = tenantRoutesSource.indexOf(
      'tenantRoutes.post("/", platformAuthMiddleware()',
    );
    expect(tenantCreateStart).toBeGreaterThanOrEqual(0);
    expect(
      tenantRoutesSource.indexOf(
        'requirePlatformRouteScope(c, "platform:write")',
        tenantCreateStart,
      ),
    ).toBeGreaterThan(tenantCreateStart);
    expect(
      tenantRoutesSource.indexOf(
        'requirePlatformRouteScope(c, "platform:tenant:create")',
        tenantCreateStart,
      ),
    ).toBeGreaterThan(tenantCreateStart);
  });

  it("requires explicit scoped platform keys for platform read routes", () => {
    const platformReadGuard = platformSource.indexOf('!hasPlatformScope(scopes, "platform:read")');
    const platformWriteGuard = platformSource.indexOf(
      '!hasPlatformScope(scopes, "platform:write")',
    );
    expect(platformReadGuard).toBeGreaterThanOrEqual(0);
    expect(platformWriteGuard).toBeGreaterThanOrEqual(0);
    expect(platformReadGuard).toBeLessThan(platformWriteGuard);
    expect(platformSource).toContain("Platform read routes require a scoped platform key");
  });

  it("reserves internal tenant ids from platform tenant creation", () => {
    expect(platformSource).toContain('const PLATFORM_AUDIT_TENANT_ID = "platform"');
    expect(platformSource).toContain("function isReservedTenantId");
    const tenantCreateStart = platformSource.indexOf('platform.post("/tenants"');
    expect(tenantCreateStart).toBeGreaterThanOrEqual(0);
    expect(platformSource.indexOf("isReservedTenantId(body.id)", tenantCreateStart)).toBeLessThan(
      platformSource.indexOf(".insert(tenants)", tenantCreateStart),
    );
    expect(platformSource).toContain('return tenantId.toLowerCase().startsWith("personal-")');
  });

  it("prevents tenant id reuse when retained tenant-scoped state exists", () => {
    expect(platformSource).toContain("async function tenantIdHasRetainedState");
    expect(platformSource).toContain("secrets.tenantId");
    expect(platformSource).toContain("secretRoutes.tenantId");
    expect(platformSource).toContain("proxyAuditLog.tenantId");
    expect(platformSource).toContain("auditEvents.tenantId");

    const tenantCreateStart = platformSource.indexOf('platform.post("/tenants"');
    expect(tenantCreateStart).toBeGreaterThanOrEqual(0);
    const tenantCreateRoute = platformSource.slice(
      tenantCreateStart,
      platformSource.indexOf('platform.get("/tenants"', tenantCreateStart),
    );
    expect(tenantCreateRoute).toContain("tenantIdHasRetainedState(body.id, tx)");
    expect(tenantCreateRoute).toContain(
      "Tenant id has retained historical state and cannot be reused",
    );
    expect(tenantCreateRoute.indexOf("tenantIdHasRetainedState(body.id, tx)")).toBeLessThan(
      tenantCreateRoute.indexOf('action: "tenant.create.authorized"'),
    );

    const legacyTenantCreateStart = tenantRoutesSource.indexOf(
      'tenantRoutes.post("/", platformAuthMiddleware()',
    );
    expect(legacyTenantCreateStart).toBeGreaterThanOrEqual(0);
    const legacyTenantCreateRoute = tenantRoutesSource.slice(
      legacyTenantCreateStart,
      tenantRoutesSource.indexOf('tenantRoutes.get("/:id"', legacyTenantCreateStart),
    );
    expect(legacyTenantCreateRoute).toContain("tenantIdHasRetainedState(body.id, tx)");
    expect(legacyTenantCreateRoute).toContain(
      "Tenant id has retained historical state and cannot be reused",
    );
    expect(legacyTenantCreateRoute.indexOf("tenantIdHasRetainedState(body.id, tx)")).toBeLessThan(
      legacyTenantCreateRoute.indexOf('action: "tenant.create.authorized"'),
    );
  });

  it("requires fine-grained platform scopes for token, member, and identity routes", () => {
    expect(platformSource).toContain("function requirePlatformRouteScope");
    expectBefore(
      'requirePlatformRouteScope(c, "platform:stats:read")',
      "steward_bootstrap.platform_stats()",
    );
    expectBefore(
      'requirePlatformRouteScope(c, "platform:tenant:read")',
      "steward_bootstrap.platform_tenants",
    );
    expectBefore(
      'requirePlatformRouteScope(c, "platform:agent:read")',
      "vault().listAgentsByTenant",
    );
    expect(platformSource).toContain('requirePlatformRouteScope(c, "platform:user:read")');
    expect(platformSource).toContain("candidateUserId");
    expectBefore(
      'requirePlatformRouteScope(c, "platform:user:read")',
      "serializePlatformUserIdentity(userId)",
    );
    expectBefore(
      'requirePlatformRouteScope(c, "platform:tenant-user:read")',
      ".select(tenantUserSelection())",
    );
    expectBefore(
      'requirePlatformRouteScope(c, "platform:tenant-member:read")',
      ".select({\n      userId: userTenants.userId",
    );
    expectBefore(
      'requirePlatformRouteScope(c, "platform:agent-token:create")',
      "createAgentTokenForExistingAgent(",
    );
    expectBefore(
      'requirePlatformRouteScope(c, "platform:agent-token:revoke")',
      "revocationStore.revokeAgentTokens(agentId)",
    );
    expect(platformSource).toContain("steward_bootstrap.agent_tenant_subject");
    expect(platformSource).toContain('"platform-agent-token-revocation"');
    expectBefore('requirePlatformRouteScope(c, "platform:agent:create")', "vault().createAgent");
    expectBefore(
      'requirePlatformRouteScope(c, "platform:tenant-member:write")',
      ".insert(userTenants)",
    );
    expectBefore(
      'requirePlatformRouteScope(c, "platform:user:write")',
      'action: "user.provision.create"',
    );
    expectBefore(
      'requirePlatformRouteScope(c, "platform:tenant-user:write")',
      'action: "tenant.user.metadata.update"',
    );
    expect(platformSource).toContain('requirePlatformRouteScope(c, "platform:identity-migration")');
    expect(platformSource).toContain(
      'requirePlatformRouteScope(c, "platform:identity-migration:force")',
    );
  });

  it("tenant-filtered platform user lookup returns only tenant-scoped identity state", () => {
    const lookupHelperStart = platformSource.indexOf("async function lookupPlatformUserIdentity");
    expect(lookupHelperStart).toBeGreaterThanOrEqual(0);
    const lookupHelper = platformSource.slice(
      lookupHelperStart,
      platformSource.indexOf("/**\n * GET /users/lookup", lookupHelperStart),
    );
    expect(lookupHelper).toContain("if (!tenantId) return identity");
    expect(lookupHelper).toContain("tenantIds: [tenantId]");
    expect(lookupHelper).toContain("linkedAccounts: []");
  });

  it("requires fine-grained platform scopes for destructive and credential-bearing routes", () => {
    expectBefore(
      'requirePlatformRouteScope(c, "platform:tenant-email-config:read")',
      ".select({ emailConfig: tenantConfigs.emailConfig })",
    );
    expectBefore(
      'requirePlatformRouteScope(c, "platform:tenant-oidc:read")',
      ".select({ oidcProviders: tenantConfigs.oidcProviders })",
    );
    expectBefore(
      'requirePlatformRouteScope(c, "platform:tenant-test-account:read")',
      ".select({ testAccount: tenantConfigs.testAccount })",
    );
    expectBefore(
      'requirePlatformRouteScope(c, "platform:tenant:create")',
      'action: "tenant.create.authorized"',
    );
    expectBefore(
      'requirePlatformRouteScope(c, "platform:tenant-email-config:write")',
      'action: "tenant.email_config.update.authorized"',
    );
    expectBefore(
      'requirePlatformRouteScope(c, "platform:tenant-oidc:write")',
      'action: "tenant.oidc_providers.update.authorized"',
    );
    expectBefore(
      'requirePlatformRouteScope(c, "platform:tenant-test-account:write")',
      "createTenantTestAccountConfig()",
    );
    expectBefore(
      'requirePlatformRouteScope(c, "platform:tenant:delete")',
      'action: "tenant.delete.authorized"',
    );
    expectBefore(
      'requirePlatformRouteScope(c, "platform:tenant-policy:write")',
      ".select({ id: tenants.id })",
    );
    expectBefore(
      'requirePlatformRouteScope(c, "platform:user-lifecycle:write")',
      'action: deactivated ? "user.deactivate.authorized" : "user.reactivate.authorized"',
    );
    expectBefore(
      'requirePlatformRouteScope(c, "platform:user:delete")',
      'action: "user.delete.authorized"',
    );
  });

  it("writes authorization audit events before sensitive platform mutations", () => {
    expectBefore('action: "tenant.create.authorized"', ".insert(tenants)");
    expectBefore('action: "tenant.api_key.create.authorized"', ".insert(tenants)");
    // Authorization-before-mutation for the platform tenant-config routes is
    // enforced by a tenant_configs trigger against mounted routes in
    // platform-tenant-config-audit-atomicity.test.ts (#716).
    expectBefore('action: "tenant.delete.authorized"', "revocationStore.revokeAgentTokens");
    expectBefore('action: "tenant.delete.authorized"', "revocationStore.revokeUserTokens");
    expectBefore(
      'action: "agent.token.revoke_all.authorized"',
      "revocationStore.revokeAgentTokens(agentId)",
    );
    expectBefore('action: "agent.create.authorized"', "vault().createAgent");
    expectBefore('action: "user.metadata.update.authorized"', ".update(users)");
  });

  // Commit-or-rollback atomicity of these routes with their required audits is
  // proven behaviorally against mounted routes with database triggers in
  // platform-tenant-config-audit-atomicity.test.ts (#716). PGLite is a single
  // connection and cannot observe row locks, so this is a source check only: it
  // asserts that each route's source contains a FOR UPDATE clause and that the
  // retired compensation helpers are absent. It does not prove that the lock
  // blocks a concurrent writer; that needs a multi-connection Postgres test.
  it("declares FOR UPDATE in each platform tenant-config route source and keeps compensation helpers retired", () => {
    expect(platformSource).not.toContain("snapshotPlatformTenantConfigRow");
    expect(platformSource).not.toContain("restorePlatformTenantConfigRow");
    for (const marker of [
      'platform.patch("/tenants/:tenantId/email-config"',
      'platform.patch("/tenants/:tenantId/join-mode"',
      'platform.put("/tenants/:tenantId/oidc-providers"',
      'platform.post("/tenants/:tenantId/test-account"',
      'platform.delete("/tenants/:tenantId/test-account"',
      'platform.delete("/tenants/:tenantId/email-config"',
    ]) {
      const start = platformSource.indexOf(marker);
      expect(start).toBeGreaterThanOrEqual(0);
      const nextRoute = platformSource.indexOf("\nplatform.", start + marker.length);
      const route = platformSource.slice(start, nextRoute === -1 ? undefined : nextRoute);
      expect(route).toContain('.for("update")');
    }
  });

  it("atomically creates tenants and compensates non-atomic agent creation", () => {
    // #966: agent creation is one committed ordered vault unit whose
    // completion audit shares the creation's rollback boundary, so there is
    // no compensating delete helper to keep in sync with the schema.
    expect(platformSource).not.toContain("deletePlatformCreatedAgent");

    const tenantCreateStart = platformSource.indexOf('platform.post("/tenants"');
    const tenantCreateRoute = platformSource.slice(
      tenantCreateStart,
      platformSource.indexOf('platform.get("/tenants"', tenantCreateStart),
    );
    const tenantInsert = tenantCreateRoute.indexOf(".insert(tenants)");
    const finalTenantAudit = tenantCreateRoute.indexOf('action: "tenant.create"', tenantInsert);
    const auditedTransaction = tenantCreateRoute.indexOf("withTenantAuditedTransaction(body.id");
    const requiredAudit = tenantCreateRoute.indexOf("await appendAudit({");
    expect(auditedTransaction).toBeGreaterThanOrEqual(0);
    expect(requiredAudit).toBeGreaterThan(auditedTransaction);
    expect(tenantInsert).toBeGreaterThanOrEqual(0);
    expect(finalTenantAudit).toBeGreaterThan(tenantInsert);
    expect(tenantCreateRoute).not.toContain("deletePlatformCreatedTenant");

    const agentCreateStart = platformSource.indexOf('platform.post("/tenants/:id/agents"');
    const agentCreateRoute = platformSource.slice(
      agentCreateStart,
      platformSource.indexOf('platform.post("/tenants/:id/agents/batch"', agentCreateStart),
    );
    const createAgent = agentCreateRoute.indexOf("vault().createAgent");
    const finalAgentAudit = agentCreateRoute.indexOf('action: "agent.create"', createAgent);
    const committedUnit = agentCreateRoute.indexOf("runCommittedUnit(tenantId");
    const withinUnit = agentCreateRoute.indexOf("withinUnit:", createAgent);
    const unitAppend = agentCreateRoute.indexOf("appendRequiredAuditOnTransaction(tx", withinUnit);
    expect(committedUnit).toBeGreaterThanOrEqual(0);
    expect(createAgent).toBeGreaterThan(committedUnit);
    // The completion audit is appended inside the vault unit, on its tx.
    expect(withinUnit).toBeGreaterThan(createAgent);
    expect(unitAppend).toBeGreaterThan(withinUnit);
    expect(finalAgentAudit).toBeGreaterThan(unitAppend);
    expect(agentCreateRoute).not.toContain("writeAuditEvent(");
  });

  it("keeps membership role and linked-account transfer updates audit-atomic", () => {
    const roleStart = platformSource.indexOf('platform.patch("/tenants/:id/members/:userId"');
    const roleRoute = platformSource.slice(roleStart);
    // Deferred-chain audited unit (#966): same atomicity, chain lock last.
    expect(roleRoute).toContain("withOrderedAuditedTransaction(");
    expect(roleRoute).toContain("appendRequiredAudit");
    expect(roleRoute).not.toContain("set({ role: updated.previousRole })");
    const transferStart = platformSource.indexOf(
      'platform.post("/users/:userId/accounts/:provider/:providerAccountId/transfer"',
    );
    const transferRoute = platformSource.slice(
      transferStart,
      platformSource.indexOf("\nplatform.", transferStart + 1),
    );
    expect(transferRoute).toContain("withPlatformLinkedAccountTransaction(");
    expect(transferRoute).toContain("appendRequiredAudit({");
    expect(transferRoute).not.toContain("set({ userId: fromUserId })");

    const deactivateStart = platformSource.indexOf('platform.patch("/users/:userId/deactivate"');
    const deactivateRoute = platformSource.slice(
      deactivateStart,
      platformSource.indexOf("\nplatform.", deactivateStart + 1),
    );
    expect(deactivateRoute).toContain("platform_set_user_deactivation");
    expect(platformSource).toContain("continueWithTenantDatabase");
  });

  it("commits global metadata and its required audit in one platform transaction", () => {
    const start = platformSource.indexOf('platform.patch("/users/:userId/metadata"');
    const route = platformSource.slice(start, platformSource.indexOf("\nplatform.", start + 1));
    expect(route).toContain("withPlatformAuthorityDatabase");
    expect(route).toContain("withTenantAuditedTransactionOnDb");
    expect(route).toContain("FOR UPDATE");
    expect(route).toContain("appendRequiredAudit");
    expect(route).not.toContain("customMetadata: existing.customMetadata");
  });

  it("commits invitation state and required audit events atomically", () => {
    const createStart = platformSource.indexOf('platform.post("/tenants/:id/invitations"');
    const createRoute = platformSource.slice(
      createStart,
      platformSource.indexOf(
        'platform.delete("/tenants/:id/invitations/:invitationId"',
        createStart,
      ),
    );
    expect(createRoute).toContain("withTenantAuditedTransaction(");
    expect(createRoute).toContain("appendRequiredAudit");
    expect(createRoute).toContain('action: "tenant.invitation.create"');
    expect(createRoute).not.toContain("previousPendingInvitations");

    const revokeStart = platformSource.indexOf(
      'platform.delete("/tenants/:id/invitations/:invitationId"',
    );
    const revokeRoute = platformSource.slice(
      revokeStart,
      platformSource.indexOf('platform.post("/tenants/:id/members"', revokeStart),
    );
    expect(revokeRoute).toContain('action: "tenant.invitation.revoke"');
    expect(revokeRoute.indexOf('action: "tenant.invitation.revoke"')).toBeGreaterThan(
      revokeRoute.indexOf(".update(tenantInvitations)"),
    );
    expect(revokeRoute).toContain("appendRequiredAudit");
    expect(revokeRoute).not.toContain("status: candidate.status");
  });

  it("serializes join-mode authorization with self-service membership creation", () => {
    const joinModeStart = platformSource.indexOf('platform.patch("/tenants/:tenantId/join-mode"');
    const joinModeRoute = platformSource.slice(
      joinModeStart,
      platformSource.indexOf("\nplatform.", joinModeStart + 1),
    );
    expect(joinModeRoute).toContain("withTenantAuditedTransaction(");
    expect(joinModeRoute).toContain("lockTenantOwnerLifecycle(tx, tenantId)");
    expect(joinModeRoute).toContain('action: "tenant.join_mode.update"');
    expect(joinModeRoute).not.toContain("restorePlatformTenantConfigRow");
  });

  it("locks account unlink and transfer last-login checks through mutation", () => {
    expect(platformSource).toContain("lockPlatformUserAccount(tx, userId)");
    expect(platformSource).toContain("lockPlatformUserAccount(tx, lockedUserId)");
    expect(sessionLockSource).toContain("platform_user_account_");
    expect(sessionLockSource).toContain("pg_advisory_xact_lock");
    expect(platformSource).toContain("lockUserSession(tx, userId)");
    expect(platformSource).toContain("lockUserSessions(tx, [fromUserId, toUserId])");
    expect(platformSource).toContain('action: "user.delete.authorized"');
    expect(platformSource).toContain("Cannot unlink the user's last login method");
    expect(platformSource).toContain("Cannot transfer the source user's last login method");
  });

  it("fails closed for global identity migration account mutations", () => {
    expect(platformSource).toContain("STEWARD_ALLOW_PLATFORM_IDENTITY_MIGRATION");
    expect(platformSource).toContain("platformIdentityMigrationAllowed()");
    expect(platformSource).toContain("platformIdentityMigrationDisabledResponse(c)");
    const linkStart = platformSource.indexOf('platform.post("/users/:userId/accounts"');
    const unlinkStart = platformSource.indexOf(
      'platform.delete("/users/:userId/accounts/:provider/:providerAccountId"',
    );
    const transferStart = platformSource.indexOf(
      'platform.post("/users/:userId/accounts/:provider/:providerAccountId/transfer"',
    );
    expect(linkStart).toBeGreaterThanOrEqual(0);
    expect(unlinkStart).toBeGreaterThanOrEqual(0);
    expect(transferStart).toBeGreaterThanOrEqual(0);
    expect(platformSource.indexOf("platformIdentityMigrationAllowed()", linkStart)).toBeLessThan(
      platformSource.indexOf(".insert(accounts)", linkStart),
    );
    expect(platformSource.indexOf("platformIdentityMigrationAllowed()", unlinkStart)).toBeLessThan(
      platformSource.indexOf(".delete(accounts)", unlinkStart),
    );
    expect(
      platformSource.indexOf("platformIdentityMigrationAllowed()", transferStart),
    ).toBeLessThan(platformSource.indexOf(".update(accounts)", transferStart));
  });

  it("does not expose tenant test-account OTPs through read-only platform metadata", () => {
    expect(platformSource).toContain("redactedTestAccount");
    const getStart = platformSource.indexOf('platform.get("/tenants/:tenantId/test-account"');
    const postStart = platformSource.indexOf('platform.post("/tenants/:tenantId/test-account"');
    expect(getStart).toBeGreaterThanOrEqual(0);
    expect(postStart).toBeGreaterThan(getStart);
    const getRoute = platformSource.slice(getStart, postStart);
    expect(getRoute).toContain("redactedTestAccount");
    expect(getRoute).toContain('requirePlatformRouteScope(c, "platform:tenant-test-account:read")');
    expect(getRoute).not.toContain("publicTestAccount(row?.testAccount)");
  });

  it("does not downgrade shared revocation failures to process-local memory", async () => {
    const { RedisRevocationStore, RevocationUnavailableError } = await import("@stwd/auth");
    const fail = async () => {
      throw new Error("unreachable");
    };
    const store = new RedisRevocationStore(() => ({ get: fail, set: fail, eval: fail }));
    await expect(store.revokeAgentTokens("agent")).rejects.toBeInstanceOf(
      RevocationUnavailableError,
    );
    await expect(store.revokeUserTokens("user")).rejects.toBeInstanceOf(RevocationUnavailableError);
    await expect(store.getAgentRevokedBefore("agent")).rejects.toBeInstanceOf(
      RevocationUnavailableError,
    );
    await expect(store.getUserRevokedBefore("user")).rejects.toBeInstanceOf(
      RevocationUnavailableError,
    );
  });

  it("revokes user access tokens conservatively before tenant membership removal", () => {
    const memberDeleteStart = platformSource.indexOf(
      'platform.delete("/tenants/:id/members/:userId"',
    );
    expect(memberDeleteStart).toBeGreaterThanOrEqual(0);
    expect(
      platformSource.indexOf("revocationStore.revokeUserTokens(userId)", memberDeleteStart),
    ).toBeLessThan(platformSource.indexOf(".delete(userTenants)", memberDeleteStart));
    expect(
      platformSource.indexOf("revokedUserTokensIssuedBefore", memberDeleteStart),
    ).toBeGreaterThan(memberDeleteStart);

    const tenantDeleteStart = platformSource.indexOf('platform.delete("/tenants/:id"');
    expect(tenantDeleteStart).toBeGreaterThanOrEqual(0);
    expect(platformSource.indexOf("tenantMembers", tenantDeleteStart)).toBeGreaterThan(
      tenantDeleteStart,
    );
    const tenantDeleteRoute = platformSource.slice(
      tenantDeleteStart,
      platformSource.indexOf('platform.put("/tenants/:id/policies"', tenantDeleteStart),
    );
    expect(tenantDeleteRoute).not.toContain("revocationStore.revokeAgentTokens(agent.id)");
    expect(tenantDeleteRoute).not.toContain("revocationStore.revokeUserTokens(member.userId)");
    expect(tenantDeleteRoute).toContain("applyCommittedTenantDeletionRevocations");
    expect(
      tenantDeleteRoute.lastIndexOf("applyCommittedTenantDeletionRevocations"),
    ).toBeGreaterThan(tenantDeleteRoute.indexOf("tx.delete(tenants)"));
    expect(platformSource).toContain('action: "tenant.delete.token_revocation_completed"');
    expect(platformSource).toContain("revocationJobId");
    expect(platformSource).toContain("agentIds: tenantAgents.map");
    expect(platformSource).toContain("if (failures > 0) return");
    expect(platformSource).not.toContain('"tenant.delete.token_revocation_deferred"');
  });

  it("removes non-cascading tenant credential state during tenant deletion", () => {
    const tenantDeleteStart = platformSource.indexOf('platform.delete("/tenants/:id"');
    expect(tenantDeleteStart).toBeGreaterThanOrEqual(0);
    const tenantDeleteRoute = platformSource.slice(
      tenantDeleteStart,
      platformSource.indexOf('platform.put("/tenants/:id/policies"', tenantDeleteStart),
    );
    expect(tenantDeleteRoute).toContain("tx.delete(secretRoutes)");
    expect(tenantDeleteRoute).toContain("tx.delete(secrets)");
    expect(tenantDeleteRoute).toContain("tx.delete(proxyAuditLog)");
    expect(tenantDeleteRoute).toContain("cleanupOptionalTenantCapabilities(tx, tenantId)");
    expect(tenantDeleteRoute.indexOf("tx.delete(secretRoutes)")).toBeLessThan(
      tenantDeleteRoute.indexOf("tx.delete(secrets)"),
    );
    expect(tenantDeleteRoute.indexOf("tx.delete(secrets)")).toBeLessThan(
      tenantDeleteRoute.indexOf("tx.delete(tenants)"),
    );
  });

  it("revokes tenant member sessions before platform role changes take effect", () => {
    const memberRoleUpdateStart = platformSource.indexOf(
      'platform.patch("/tenants/:id/members/:userId"',
    );
    expect(memberRoleUpdateStart).toBeGreaterThanOrEqual(0);
    expect(
      platformSource.indexOf("revocationStore.revokeUserTokens(userId", memberRoleUpdateStart),
    ).toBeLessThan(platformSource.indexOf(".set({ role })", memberRoleUpdateStart));
    expect(platformSource.indexOf(".delete(refreshTokens)", memberRoleUpdateStart)).toBeLessThan(
      platformSource.indexOf(".set({ role })", memberRoleUpdateStart),
    );
    expect(
      platformSource.indexOf("revokedUserTokensIssuedBefore", memberRoleUpdateStart),
    ).toBeGreaterThan(memberRoleUpdateStart);
  });

  it("counts only active owners before destructive owner lifecycle changes", () => {
    expect(platformSource).toContain("function activeTenantOwnerCount");
    expect(platformSource).toContain("isNull(users.deactivatedAt)");
    expect(platformSource).toContain("innerJoin(users, eq(users.id, userTenants.userId))");
    expect(platformSource).toContain("function tenantOwnerLifecycleLockKey");
    expect(platformSource).toContain("tenant_owner_lifecycle_${tenantId}");
    expect(rlsMigrationSource).toContain("platform_set_user_deactivation");
    expect(rlsMigrationSource).toContain("platform_delete_user");
    expect(rlsMigrationSource).toContain("u.deactivated_at IS NULL");
    expect(rlsMigrationSource).toContain("Cannot deactivate the sole active tenant owner");
    expect(rlsMigrationSource).toContain("Cannot delete the sole active tenant owner");
    expect(personalLifecycleMigrationSource).toContain(
      "personal_tenant_id text := 'personal-' || p_user_id::text",
    );
    expect(personalLifecycleMigrationSource).toContain("count(*) FILTER (");
    expect(personalLifecycleMigrationSource).toContain(
      "WHERE ut.user_id = p_user_id AND ut.role = 'owner'",
    );
    expect(personalLifecycleMigrationSource).toContain(
      "Personal tenant membership invariant violated",
    );
    expect(personalLifecycleMigrationSource).toContain(
      "owner_tenant.tenant_id = personal_tenant_id",
    );
    expect(personalLifecycleMigrationSource).toContain("CONTINUE;");
    expect(platformSource).not.toContain("platform_member_${tenantId}");

    for (const marker of [
      'platform.delete("/tenants/:id/members/:userId"',
      'platform.patch("/tenants/:id/members/:userId"',
    ]) {
      const routeStart = platformSource.indexOf(marker);
      expect(routeStart).toBeGreaterThanOrEqual(0);
      const nextRoute = platformSource.indexOf("\nplatform.", routeStart + marker.length);
      const routeSource = platformSource.slice(
        routeStart,
        nextRoute === -1 ? platformSource.length : nextRoute,
      );
      expect(routeSource).toContain("lockTenantOwnerLifecycle");
    }
  });
});
