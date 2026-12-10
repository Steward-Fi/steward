/**
 * Mounted PGLite proof that DELETE /user/me/accounts/:provider/:providerAccountId
 * commits or rolls back as one unit with its required `user.account.unlink`
 * audit.
 *
 * Every case drives the real route against an in-memory PGLite database and
 * compares complete row snapshots. The completion audit is failed by a database
 * trigger, so the rollback observed here is the transaction's own, not a
 * compensating write. Nothing here inspects route source text.
 */

import { afterAll, beforeAll, beforeEach, describe, expect, it, setDefaultTimeout } from "bun:test";
import { revocationStore } from "@stwd/auth";
import {
  __resetAuditHmacKeyCacheForTests,
  accounts,
  auditEvents,
  authenticators,
  closeDb,
  getDb,
  refreshTokens,
  tenants,
  users,
  userTenants,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { and, asc, eq, sql } from "drizzle-orm";
import { Hono } from "hono";
import { correlationId } from "../middleware/correlation";

setDefaultTimeout(30_000);

const suffix = crypto.randomUUID().replaceAll("-", "");
const FAIL_FN = `fail_user_unlink_audit_${suffix}`;
const MUTATED_ENV = [
  "STEWARD_PGLITE_MEMORY",
  "STEWARD_MASTER_PASSWORD",
  "STEWARD_JWT_SECRET",
  "STEWARD_AUDIT_HMAC_KEY",
] as const;
const originalEnv = new Map(MUTATED_ENV.map((name) => [name, process.env[name]]));

let app: Hono;
let createSessionToken: typeof import("../routes/auth").createSessionToken;

/** Make the audit_events insert trigger reject exactly these actions. */
async function rejectAuditActions(actions: string[]): Promise<void> {
  const list = (actions.length > 0 ? actions : ["__reject_nothing__"])
    .map((action) => `'${action}'`)
    .join(",");
  await getDb().execute(
    sql.raw(
      `CREATE OR REPLACE FUNCTION ${FAIL_FN}() RETURNS trigger AS $$ BEGIN IF NEW.tenant_id LIKE 'personal-%' AND NEW.action IN (${list}) THEN RAISE EXCEPTION 'forced unlink audit failure'; END IF; RETURN NEW; END; $$ LANGUAGE plpgsql`,
    ),
  );
}

type Fixture = {
  userId: string;
  tenantId: string;
  googleId: string;
  googleAccountRowId: string;
  passkeyCredentialId: string;
  passkeyRowId: string;
};

/**
 * A user whose login methods are exactly: an optional verified email, one
 * linked Google account, and one passkey. Two refresh tokens exist so their
 * deletion (or survival) is observable.
 */
async function createFixture(options: { email?: boolean } = {}): Promise<Fixture> {
  const tag = crypto.randomUUID().replaceAll("-", "");
  const userId = crypto.randomUUID();
  const tenantId = `personal-${userId}`;
  const googleId = `google-${tag}`;
  const passkeyCredentialId = `passkey-${tag}`;
  const db = getDb();
  // A personal tenant and its single canonical owner must commit together.
  await db.transaction(async (tx) => {
    await tx.insert(users).values({
      id: userId,
      email: options.email === false ? null : `${tag}@example.test`,
      emailVerified: options.email !== false,
    });
    await tx.insert(tenants).values({ id: tenantId, name: tenantId, apiKeyHash: `hash-${tag}` });
    await tx.insert(userTenants).values({ userId, tenantId, role: "owner" });
  });
  const [google] = await db
    .insert(accounts)
    .values({ userId, provider: "google", providerAccountId: googleId })
    .returning({ id: accounts.id });
  const [passkey] = await db
    .insert(authenticators)
    .values({
      userId,
      credentialId: passkeyCredentialId,
      credentialPublicKey: `public-key-${tag}`,
      counter: 0,
      credentialDeviceType: "platform",
      credentialBackedUp: true,
      transports: ["internal"],
    })
    .returning({ id: authenticators.id });
  await db.insert(refreshTokens).values(
    ["a", "b"].map((slot) => ({
      id: `refresh-${slot}-${tag}`,
      userId,
      tenantId,
      tokenHash: `refresh-hash-${slot}-${tag}`,
      expiresAt: new Date(Date.now() + 60_000),
    })),
  );
  return {
    userId,
    tenantId,
    googleId,
    googleAccountRowId: google.id,
    passkeyCredentialId,
    passkeyRowId: passkey.id,
  };
}

async function snapshot(fixture: Fixture) {
  const db = getDb();
  const audits = await db
    .select({ action: auditEvents.action })
    .from(auditEvents)
    .where(eq(auditEvents.tenantId, fixture.tenantId))
    .orderBy(asc(auditEvents.id));
  return {
    accounts: await db
      .select()
      .from(accounts)
      .where(eq(accounts.userId, fixture.userId))
      .orderBy(asc(accounts.id)),
    passkeys: await db
      .select()
      .from(authenticators)
      .where(eq(authenticators.userId, fixture.userId))
      .orderBy(asc(authenticators.id)),
    refreshTokens: await db
      .select()
      .from(refreshTokens)
      .where(eq(refreshTokens.userId, fixture.userId))
      .orderBy(asc(refreshTokens.id)),
    audits: audits.map((row) => row.action),
  };
}

async function tokenFor(fixture: Fixture, options: { mfa?: boolean } = {}): Promise<string> {
  return createSessionToken("0x0000000000000000000000000000000000000000", fixture.tenantId, {
    userId: fixture.userId,
    tenantId: fixture.tenantId,
    ...(options.mfa === false ? {} : { mfaVerifiedAt: Date.now() }),
  });
}

async function unlink(token: string, provider: string, providerAccountId: string) {
  const response = await app.request(
    `/user/me/accounts/${provider}/${encodeURIComponent(providerAccountId)}`,
    { method: "DELETE", headers: { Authorization: `Bearer ${token}` } },
  );
  return {
    status: response.status,
    json: (await response.json()) as {
      ok: boolean;
      error?: string;
      data?: Record<string, unknown>;
    },
  };
}

async function sessionStatus(token: string): Promise<number> {
  const response = await app.request("/user/me/accounts", {
    headers: { Authorization: `Bearer ${token}` },
  });
  return response.status;
}

/**
 * Run `interleave` once at the revocation cutoff: after the route's unlocked
 * pre-read and authorization audit, immediately before its audited transaction
 * re-reads the linked accounts. This is the stale-read window.
 */
function atRevocationCutoff(interleave: () => Promise<void>): () => void {
  const original = revocationStore.revokeUserTokens.bind(revocationStore);
  let fired = false;
  revocationStore.revokeUserTokens = (async (...args: Parameters<typeof original>) => {
    if (!fired) {
      fired = true;
      await interleave();
    }
    return original(...args);
  }) as typeof revocationStore.revokeUserTokens;
  return () => {
    revocationStore.revokeUserTokens = original;
  };
}

/** Session tokens are revoked up to the next whole second; wait it out. */
async function waitPastRevocationCutoff(): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, 2_100));
}

beforeAll(async () => {
  process.env.STEWARD_PGLITE_MEMORY = "true";
  process.env.STEWARD_MASTER_PASSWORD = "user-unlink-audit-rollback-master-password";
  process.env.STEWARD_JWT_SECRET = "user-unlink-audit-rollback-jwt-secret-32chars";
  process.env.STEWARD_AUDIT_HMAC_KEY = "user-unlink-audit-rollback-audit-hmac-key-with-entropy";
  __resetAuditHmacKeyCacheForTests();

  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => client.close());
  await rejectAuditActions([]);
  await getDb().execute(
    sql.raw(
      `CREATE TRIGGER ${FAIL_FN} BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION ${FAIL_FN}()`,
    ),
  );

  const authModule = await import("../routes/auth");
  const { userRoutes } = await import("../routes/user");
  createSessionToken = authModule.createSessionToken;
  await authModule.initAuthStores(false);
  app = new Hono();
  app.use("*", correlationId);
  app.route("/user", userRoutes);
  app.onError((_error, c) => c.json({ ok: false, error: "Internal server error" }, 500));
});

beforeEach(async () => {
  await rejectAuditActions([]);
});

afterAll(async () => {
  await getDb().execute(sql.raw(`DROP TRIGGER IF EXISTS ${FAIL_FN} ON audit_events`));
  await getDb().execute(sql.raw(`DROP FUNCTION IF EXISTS ${FAIL_FN}()`));
  await closeDb();
  for (const name of MUTATED_ENV) {
    const original = originalEnv.get(name);
    if (original === undefined) delete process.env[name];
    else process.env[name] = original;
  }
  __resetAuditHmacKeyCacheForTests();
});

describe("linked-account unlink audit atomicity (mounted PGLite)", () => {
  for (const kind of ["google", "passkey"] as const) {
    it(`rolls back a ${kind} unlink completely when the completion audit fails, then commits cleanly on retry`, async () => {
      const fixture = await createFixture();
      const providerAccountId = kind === "google" ? fixture.googleId : fixture.passkeyCredentialId;
      const rowId = kind === "google" ? fixture.googleAccountRowId : fixture.passkeyRowId;
      await rejectAuditActions(["user.account.unlink"]);
      const before = await snapshot(fixture);
      const token = await tokenFor(fixture);

      const failed = await unlink(token, kind, providerAccountId);
      expect(failed.status).toBe(500);
      expect(failed.json).toEqual({
        ok: false,
        error: "Internal server error",
        data: { accountUnlinked: false, sessionsRevoked: true, issuedBefore: expect.any(Number) },
      });

      // The linked account, the passkey, and every refresh token are byte-for-
      // byte what they were: same ids, same timestamps, no reconstructed rows.
      const after = await snapshot(fixture);
      expect(after.accounts).toEqual(before.accounts);
      expect(after.passkeys).toEqual(before.passkeys);
      expect(after.refreshTokens).toEqual(before.refreshTokens);
      expect(after.audits).toEqual([...before.audits, "user.account.unlink.authorized"]);
      // The revocation line is deliberately irreversible and already applied.
      expect(await sessionStatus(token)).toBe(401);

      await rejectAuditActions([]);
      await waitPastRevocationCutoff();
      const retryToken = await tokenFor(fixture);
      const retried = await unlink(retryToken, kind, providerAccountId);
      expect(retried.status).toBe(200);
      expect(retried.json).toEqual({
        ok: true,
        data: { deleted: true, issuedBefore: expect.any(Number) },
      });

      const committed = await snapshot(fixture);
      if (kind === "google") {
        expect(committed.accounts).toEqual([]);
        expect(committed.passkeys).toEqual(before.passkeys);
      } else {
        expect(committed.accounts).toEqual(before.accounts);
        expect(committed.passkeys).toEqual([]);
      }
      expect(committed.refreshTokens).toEqual([]);
      expect(committed.audits).toEqual([
        ...after.audits,
        "user.account.unlink.authorized",
        "user.account.unlink",
      ]);
      const [completion] = await getDb()
        .select()
        .from(auditEvents)
        .where(
          and(
            eq(auditEvents.tenantId, fixture.tenantId),
            eq(auditEvents.action, "user.account.unlink"),
          ),
        );
      expect(completion).toMatchObject({
        actorType: "user",
        actorId: fixture.userId,
        resourceType: "user",
        resourceId: fixture.userId,
        metadata: {
          provider: kind,
          providerAccountId,
          accountId: rowId,
          issuedBefore: retried.json.data?.issuedBefore,
        },
      });
      expect(await sessionStatus(retryToken)).toBe(401);
    });
  }

  it("mutates nothing and revokes nothing when the authorization audit fails", async () => {
    const fixture = await createFixture();
    await rejectAuditActions(["user.account.unlink.authorized"]);
    const before = await snapshot(fixture);
    const token = await tokenFor(fixture);

    const response = await unlink(token, "google", fixture.googleId);
    expect(response.status).toBe(500);
    expect(await snapshot(fixture)).toEqual(before);
    // Failing before the cutoff leaves the caller's session usable.
    expect(await sessionStatus(token)).toBe(200);
  });
});

describe("linked-account unlink re-reads state inside the audited transaction", () => {
  it("returns 404 without a completion audit when the account disappears after the pre-read", async () => {
    const fixture = await createFixture();
    const token = await tokenFor(fixture);
    const restore = atRevocationCutoff(async () => {
      await getDb().delete(accounts).where(eq(accounts.id, fixture.googleAccountRowId));
    });
    let response: Awaited<ReturnType<typeof unlink>>;
    try {
      response = await unlink(token, "google", fixture.googleId);
    } finally {
      restore();
    }
    expect(response.status).toBe(404);
    expect(response.json).toEqual({
      ok: false,
      error: "Linked account not found",
      data: { accountUnlinked: false, sessionsRevoked: true, issuedBefore: expect.any(Number) },
    });
    const after = await snapshot(fixture);
    expect(after.passkeys).toHaveLength(1);
    // The refresh-token delete inside the failed transaction rolled back too.
    expect(after.refreshTokens).toHaveLength(2);
    expect(after.audits).toEqual(["user.account.unlink.authorized"]);
  });

  it("returns 409 and keeps the account when it became the last login method after the pre-read", async () => {
    const fixture = await createFixture({ email: false });
    const token = await tokenFor(fixture);
    const restore = atRevocationCutoff(async () => {
      await getDb().delete(authenticators).where(eq(authenticators.id, fixture.passkeyRowId));
    });
    let response: Awaited<ReturnType<typeof unlink>>;
    try {
      response = await unlink(token, "google", fixture.googleId);
    } finally {
      restore();
    }
    expect(response.status).toBe(409);
    expect(response.json).toEqual({
      ok: false,
      error: "Cannot unlink the user's last login method",
      data: { accountUnlinked: false, sessionsRevoked: true, issuedBefore: expect.any(Number) },
    });
    const after = await snapshot(fixture);
    expect(after.accounts.map((row) => row.id)).toEqual([fixture.googleAccountRowId]);
    expect(after.refreshTokens).toHaveLength(2);
    expect(after.audits).toEqual(["user.account.unlink.authorized"]);
  });

  it("rejects the last login method, another user's account, and a session without recent MFA before any write", async () => {
    const owner = await createFixture();
    const other = await createFixture();
    const lastMethod = await createFixture({ email: false });
    await getDb().delete(authenticators).where(eq(authenticators.id, lastMethod.passkeyRowId));
    const before = {
      owner: await snapshot(owner),
      other: await snapshot(other),
      lastMethod: await snapshot(lastMethod),
    };

    const ownerToken = await tokenFor(owner);
    const crossUser = await unlink(ownerToken, "google", other.googleId);
    expect(crossUser.status).toBe(404);
    expect(crossUser.json).toEqual({ ok: false, error: "Linked account not found" });

    const crossUserPasskey = await unlink(ownerToken, "passkey", other.passkeyCredentialId);
    expect(crossUserPasskey.status).toBe(404);

    const noMfa = await unlink(await tokenFor(owner, { mfa: false }), "google", owner.googleId);
    expect(noMfa.status).toBe(403);
    expect(noMfa.json.error).toContain("recent MFA");

    const lastMethodToken = await tokenFor(lastMethod);
    const last = await unlink(lastMethodToken, "google", lastMethod.googleId);
    expect(last.status).toBe(409);
    expect(last.json).toEqual({ ok: false, error: "Cannot unlink the user's last login method" });

    expect(await snapshot(owner)).toEqual(before.owner);
    expect(await snapshot(other)).toEqual(before.other);
    expect(await snapshot(lastMethod)).toEqual(before.lastMethod);
    // None of these reached the revocation cutoff.
    expect(await sessionStatus(ownerToken)).toBe(200);
    expect(await sessionStatus(lastMethodToken)).toBe(200);
  });
});
