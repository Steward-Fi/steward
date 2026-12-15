import { describe, expect, test } from "bun:test";
import ts from "typescript";

const source = await Bun.file(new URL("../routes/auth.ts", import.meta.url)).text();
const oidcProviderSource = await Bun.file(
  new URL("../routes/oidc-provider.ts", import.meta.url),
).text();

function sourceBetween(startMarker: string, endMarker: string, text = source): string {
  const start = text.indexOf(startMarker);
  const end = text.indexOf(endMarker, start + 1);
  expect(start).toBeGreaterThanOrEqual(0);
  expect(end).toBeGreaterThan(start);
  return text.slice(start, end);
}

const RLS_AUDIT_WRAPPERS = new Set(["withVerifiedAuthTenant", "withPreAuthTenant"]);

/**
 * Walk the TypeScript AST for `text` and return the 1-based line numbers of any
 * `writeAuditEvent(...)` call that is NOT inside the callback argument of a
 * `withVerifiedAuthTenant(...)` or `withPreAuthTenant(...)` call.
 */
function findUnwrappedWriteAuditCalls(text: string, fileName: string): number[] {
  const sf = ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const unwrappedLines: number[] = [];

  function visit(node: ts.Node, inGuardedCallback: boolean): void {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression)) {
      const callee = node.expression.text;
      if (callee === "writeAuditEvent" && !inGuardedCallback) {
        const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
        unwrappedLines.push(line + 1);
      }
      if (RLS_AUDIT_WRAPPERS.has(callee) && node.arguments.length >= 3) {
        const callbackArg = node.arguments[node.arguments.length - 1];
        for (const arg of node.arguments) {
          visit(arg, inGuardedCallback || arg === callbackArg);
        }
        return;
      }
    }
    ts.forEachChild(node, (child) => visit(child, inGuardedCallback));
  }

  visit(sf, false);
  return unwrappedLines;
}

describe("auth login audit RLS boundary", () => {
  test("keeps auth.login authority exclusively inside the verified-tenant helper", () => {
    const auditHelper = sourceBetween(
      "async function writeAuthLoginAudit(",
      "async function findOrCreateWalletTenant(",
    );
    expect(auditHelper).toContain("withVerifiedAuthTenant(tenantId, userId");
    expect(auditHelper).toContain('action: "auth.login"');

    const sourceWithoutHelper = source.replace(auditHelper, "");
    expect(sourceWithoutHelper).not.toContain('action: "auth.login"');
  });

  test("routes shared OAuth/session finalization through the guarded audit helper", () => {
    const responseBuilder = sourceBetween(
      "async function buildAuthOrMfaResponse(",
      "function authExchangeJson(",
    );
    expect(responseBuilder).toContain("await writeAuthLoginAudit(c, tenantId, userId, claims)");
    expect(responseBuilder).not.toContain("await writeAuditEvent(");
  });

  test("routes the dedicated SIWE finalization audit through the guarded helper", () => {
    const siweRoute = sourceBetween(
      'auth.post("/verify", async (c) => {',
      'auth.post("/verify/solana"',
    );
    expect(siweRoute).toContain(
      "await writeAuthLoginAudit(\n    c,\n    effectiveTenantId,\n    user.id,",
    );
    expect(siweRoute).toContain('{ address, walletChain: "ethereum" }');
    expect(siweRoute).not.toContain("await writeAuditEvent({");
  });

  test("forbids any unwrapped writeAuditEvent calls in auth.ts and oidc-provider.ts", () => {
    expect(findUnwrappedWriteAuditCalls(source, "auth.ts")).toEqual([]);
    expect(findUnwrappedWriteAuditCalls(oidcProviderSource, "oidc-provider.ts")).toEqual([]);
  });

  test("passes context c to buildAuthOrMfaResponse on the test-account phone login path", () => {
    const testAccountRoute = sourceBetween('auth.post("/test/token"', "// ── SMS OTP");
    expect(testAccountRoute).toContain('authMethod: "test_account"');
    expect(testAccountRoute).toMatch(/walletAddress:\s*user\.walletAddress,\s*\},\s*c,\s*\);/);
    expect(testAccountRoute).not.toContain("await writeAuditEvent({");
  });

  test("binds OIDC provider authorize and token flows to active tenant membership and RLS audits", () => {
    const authorizeFn = sourceBetween(
      "async function handleAuthorize(",
      'oidcProviderRoutes.post("/token"',
      oidcProviderSource,
    );
    const tokenFn = oidcProviderSource.slice(
      oidcProviderSource.indexOf('oidcProviderRoutes.post("/token"'),
    );
    expect(authorizeFn).toContain("isActiveTenantMember(session.userId, session.tenantId)");
    expect(authorizeFn).toContain("withVerifiedAuthTenant(session.tenantId, session.userId");
    expect(authorizeFn).toContain('action: "auth.oidc_provider.authorize"');

    expect(tokenFn).toContain("isActiveTenantMember(stored.userId, stored.tenantId)");
    expect(tokenFn).toContain("withVerifiedAuthTenant(stored.tenantId, stored.userId");
    expect(tokenFn).toContain('action: "auth.oidc_provider.token"');
  });
});
