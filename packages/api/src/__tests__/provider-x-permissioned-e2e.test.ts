/**
 * Permissioned-X full-chain E2E (authority plane, real provider-action service +
 * approval state machine over PGLite).
 *
 * This proves the instance-level X policy vocabulary (docs/security/permissioned-x.mdx)
 * end to end through the SAME service github/X flow through:
 *
 *   propose (buildXAction -> policyArgs + non-persisted policyText) ->
 *   access allow -> composeProviderActionPolicyDecision reads the permissioned-X
 *   constraints.x block -> hard_deny / approval_required / allow -> (on approval)
 *   human approve -> safe resume -> execution_ready, with the audit chain.
 *
 * Coverage (positive + negative for each Phase-1 dimension that needs no external
 * counter — count/spend/quiet-hours require the unwired trailing-window
 * accumulator and are proven at the composer unit level in
 * packages/policy-engine/src/__tests__/permissioned-x.test.ts + fail-closed here):
 *   - contentPolicy.allowUrls=false: a URL post is policy_denied (POLICY_X_URL_FORBIDDEN),
 *     a plain post is allowed. NO execution on the denied path.
 *   - replyPolicy.summoned-only: an un-summoned reply is policy_denied
 *     (POLICY_X_REPLY_NOT_SUMMONED) — the Feb-2026 anti-spam upstream-403 class
 *     modeled as a LOCAL policy denial BEFORE the wasted billed call, surfaced as
 *     a clear failed outcome (policy_denied), NEVER outcome_unknown.
 *   - replyPolicy.summoned-only: a summoned reply reaches approval (load-bearing).
 *   - contentPolicy.blockedPatterns: a blocked-pattern post is policy_denied
 *     (POLICY_X_CONTENT_BLOCKED) via the in-memory policyText channel; a clean
 *     post is allowed — proving text reaches the composer but is NEVER persisted.
 *   - escalation.urlPostRequiresApproval: a URL post (allowUrls=true) escalates
 *     from allow to approval_required.
 *   - fail-closed: a spendPolicy rule (unwired accumulated-spend input) denies
 *     with POLICY_INPUT_UNAVAILABLE.
 *
 * MUTATION: the URL-forbidden guard is mutation-proven in
 * scripts/x-permissioned-mutation-proofs.sh (flip allowUrls false->true, watch
 * the denied URL post flip to allowed).
 */

import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  setDefaultTimeout,
  test,
} from "bun:test";
import { generateKeyPairSync, sign } from "node:crypto";
import {
  agents,
  approvalQueue,
  closeDb,
  getDb,
  intents,
  providerAccounts,
  providerActionAuditOutbox,
  providerActionBindings,
  providerGrants,
  providerOperations,
  providerRoleBindings,
  secretRoutes,
  secrets,
  tenants,
  users,
  userTenants,
  workspaces,
} from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { estimateXPostMicros, X_POST_PRICE_TABLE_V1 } from "@stwd/policy-engine";
import { buildXAction } from "@stwd/provider-x";
import {
  computeProviderPolicyInputDigest,
  computeXActionDigest,
  jcsStringify,
  sha256HexPrefixed,
  type XSummonAttestationV1,
  xCanonicalActionBytes,
  xSummonAttestationSignatureInput,
} from "@stwd/shared";
import { eq } from "drizzle-orm";
import type { ProviderPrincipalV1 } from "../middleware/provider-principal";
import {
  __setProviderPolicyClockForTests,
  providerActionService,
} from "../services/provider-action-service";

setDefaultTimeout(120_000);

const P = {
  TENANT: "tenant-xp",
  AGENT: "agent-xp",
  WORKSPACE: "22000000-0000-4000-8000-000000000001",
  ACCOUNT: "32000000-0000-4000-8000-000000000001",
  OP_URL_DENY: "42000000-0000-4000-8000-000000000001",
  OP_SUMMONED: "42000000-0000-4000-8000-000000000002",
  OP_BLOCKED: "42000000-0000-4000-8000-000000000003",
  OP_ESCALATE: "42000000-0000-4000-8000-000000000004",
  OP_SPEND: "42000000-0000-4000-8000-000000000005",
  SECRET: "52000000-0000-4000-8000-000000000001",
  ROUTE: "62000000-0000-4000-8000-000000000001",
  GRANTOR: "12000000-0000-4000-8000-000000000001",
  APPROVER: "82000000-0000-4000-8000-000000000001",
  APPROVER_BINDING: "92000000-0000-4000-8000-000000000001",
  GRANT: "a2000000-0000-4000-8000-000000000001",
} as const;

const OP_TWEET = "x.tweet.create";
const FUTURE = new Date(Date.now() + 365 * 24 * 3600_000);
const SUMMON_KEY_ID = "permissioned-x-test";
const summonKeyPair = generateKeyPairSync("ed25519");
const summonPublicRaw = summonKeyPair.publicKey
  .export({ format: "der", type: "spki" })
  .subarray(-32);

function principal(): ProviderPrincipalV1 {
  return {
    type: "agent",
    agentId: P.AGENT,
    tenantId: P.TENANT,
    platformId: null,
    issuer: "eliza-cloud",
    subject: `agent:${P.AGENT}`,
    tokenId: null,
    scopes: [],
    authenticatedAt: new Date().toISOString(),
    expiresAt: null,
    authnMethod: "agent-jwt-rs256",
  };
}

/**
 * All operations key `x.tweet.create` but each carries a DIFFERENT permissioned-X
 * rule set. The grant lists each operationKey but the seed uses distinct
 * operation rows keyed by the SAME operationKey — the service resolves by
 * (workspace, account, operationKey), so we seed ONE operation row per test and
 * wipe between. We therefore install the ACTIVE rule set per test via a helper
 * that rewrites the single operation's requestProfile.
 */
function allowRule(id: string, x?: Record<string, unknown>) {
  return {
    id,
    type: "capability-intent",
    enabled: true,
    config: {
      capabilities: [OP_TWEET],
      effect: "allow",
      ...(x ? { constraints: { x } } : {}),
    },
  };
}

async function wipe() {
  const db = getDb();
  await db.delete(providerActionAuditOutbox);
  await db.delete(approvalQueue);
  await db.delete(providerActionBindings);
  await db.delete(intents);
  await db.delete(providerGrants);
  await db.delete(providerRoleBindings);
  await db.delete(providerOperations);
  await db.delete(providerAccounts);
  await db.delete(secretRoutes);
  await db.delete(secrets);
  await db.delete(workspaces);
  await db.delete(userTenants);
  await db.delete(tenants);
}

/** Seed the base account + a single x.tweet.create operation carrying `rules`. */
async function seed(rules: unknown[]) {
  const db = getDb();
  await db.insert(tenants).values([{ id: P.TENANT, name: "XP", apiKeyHash: "hxp" }]);
  await db
    .insert(users)
    .values([
      { id: P.GRANTOR, email: "gxp@t.test" },
      { id: P.APPROVER, email: "axp@t.test" },
    ])
    .onConflictDoNothing();
  await db.insert(userTenants).values([{ userId: P.APPROVER, tenantId: P.TENANT, role: "member" }]);
  await db
    .insert(agents)
    .values([
      { id: P.AGENT, tenantId: P.TENANT, name: "AXP", walletAddress: "0x1", ownerUserId: null },
    ]);
  await db.insert(secrets).values([
    {
      id: P.SECRET,
      tenantId: P.TENANT,
      name: "x-oauth",
      ciphertext: "x",
      iv: "x",
      authTag: "x",
      salt: "x",
      version: 1,
    },
  ]);
  await db.insert(secretRoutes).values([
    {
      id: P.ROUTE,
      tenantId: P.TENANT,
      secretId: P.SECRET,
      hostPattern: "api.x.com",
      pathPattern: "/2/tweets",
      method: "POST",
      injectAs: "header",
      injectKey: "authorization",
    },
  ]);
  await db.insert(workspaces).values([
    {
      id: P.WORKSPACE,
      tenantId: P.TENANT,
      key: "xp-client",
      name: "XPC",
      environment: "production",
      createdBy: P.GRANTOR,
    },
  ]);
  await db.insert(providerAccounts).values([
    {
      id: P.ACCOUNT,
      tenantId: P.TENANT,
      workspaceId: P.WORKSPACE,
      adapterKey: "x",
      externalRef: "9999",
      displayName: "@sol",
      credentialSecretId: P.SECRET,
      credentialVersion: 1,
    },
  ]);
  await db.insert(providerOperations).values([
    {
      id: P.OP_URL_DENY,
      tenantId: P.TENANT,
      workspaceId: P.WORKSPACE,
      providerAccountId: P.ACCOUNT,
      operationKey: OP_TWEET,
      riskClass: "write",
      secretRouteId: P.ROUTE,
      requestProfile: { policyRules: rules },
    },
  ]);
  await db.insert(providerGrants).values([
    {
      id: P.GRANT,
      tenantId: P.TENANT,
      workspaceId: P.WORKSPACE,
      providerAccountId: P.ACCOUNT,
      agentId: P.AGENT,
      operationKeys: [OP_TWEET],
      environment: "production",
      expiresAt: FUTURE,
      grantedByUserId: P.GRANTOR,
      reason: "test",
    },
  ]);
  await db.insert(providerRoleBindings).values([
    {
      id: P.APPROVER_BINDING,
      tenantId: P.TENANT,
      workspaceId: P.WORKSPACE,
      principalType: "human",
      principalId: P.APPROVER,
      roleKey: "workspace_approver",
      operationKeys: [],
      environment: "production",
      status: "active",
      grantedByUserId: P.GRANTOR,
      reason: "approver",
    },
  ]);
}

function idemHash(seedStr: string): string {
  return `sha256:${Buffer.from(seedStr.padEnd(32, "0")).toString("hex").slice(0, 64)}`;
}

function signedSummonAttestation(seedStr: string, sourcePostId: string) {
  const now = new Date();
  const a: XSummonAttestationV1 = {
    schemaVersion: "steward.x-summon-attestation.v1",
    keyId: SUMMON_KEY_ID,
    audience: "steward-test",
    tenantId: P.TENANT,
    workspaceId: P.WORKSPACE,
    actorAgentId: P.AGENT,
    providerAccountId: P.ACCOUNT,
    operationKey: "x.tweet.create",
    sourcePostId,
    idempotencyKeyHash: idemHash(seedStr),
    summoned: true,
    attestedAt: new Date(now.getTime() - 1_000).toISOString(),
    expiresAt: new Date(now.getTime() + 299_000).toISOString(),
    signature: "A".repeat(86),
  };
  a.signature = sign(
    null,
    Buffer.from(xSummonAttestationSignatureInput(a), "utf8"),
    summonKeyPair.privateKey,
  ).toString("base64url");
  return a;
}

async function propose(args: unknown, seedStr: string, summonAttestation?: unknown) {
  const now = new Date();
  return providerActionService.createProviderAction({
    principal: principal(),
    workspaceId: P.WORKSPACE,
    providerAccountId: P.ACCOUNT,
    operationKey: OP_TWEET,
    build: buildXAction(OP_TWEET as never, args),
    idempotencyKeyHash: idemHash(seedStr),
    requestedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + 300_000).toISOString(),
    nonce: seedStr.padEnd(32, "N").slice(0, 32),
    requestId: null,
    summonAttestation,
  });
}

async function bindingRow(intentId: string) {
  const [b] = await getDb()
    .select()
    .from(providerActionBindings)
    .where(eq(providerActionBindings.intentId, intentId));
  return b;
}

describe("Permissioned-X full-chain E2E (authority plane, PGLite)", () => {
  beforeAll(async () => {
    process.env.STEWARD_PGLITE_MEMORY = "true";
    process.env.STEWARD_AUDIT_HMAC_KEY ||= "0".repeat(64);
    process.env.STEWARD_X_SUMMON_ATTESTATION_PUBLIC_KEYS = JSON.stringify({
      [SUMMON_KEY_ID]: summonPublicRaw.toString("base64url"),
    });
    process.env.STEWARD_X_SUMMON_ATTESTATION_AUDIENCE = "steward-test";
    const { db, client } = await createPGLiteDb("memory://");
    setPGLiteOverride(db, async () => client.close());
  });
  afterAll(async () => {
    await closeDb();
    delete process.env.STEWARD_PGLITE_MEMORY;
    delete process.env.STEWARD_X_SUMMON_ATTESTATION_PUBLIC_KEYS;
    delete process.env.STEWARD_X_SUMMON_ATTESTATION_AUDIENCE;
  });
  beforeEach(async () => {
    await wipe();
  });

  test("contentPolicy allowUrls=false: URL post is policy_denied, no execution", async () => {
    await seed([
      allowRule("11111111-1111-4111-8111-1111111111a1", { contentPolicy: { allowUrls: false } }),
    ]);
    const out = await propose({ text: "check https://waifu.fun now" }, "urldeny1");
    expect(out.kind).toBe("policy_denied");
    if (out.kind !== "policy_denied") throw new Error(`got ${out.kind}`);
    expect(out.code).toBe("POLICY_X_URL_FORBIDDEN");
    // The binding must NOT have executed.
    const b = await bindingRow(out.intentId);
    expect(b.status).not.toBe("stub_succeeded");
  });

  test.each([
    ["bare IPv4", "visit 192.168.1.1/x now", "ipdeny01"],
    ["zero-width split TLD", "visit evil.c\u200Bom now", "zwdeny01"],
  ])("contentPolicy allowUrls=false denies %s through providerActionService", async (_case, text, nonce) => {
    await seed([
      allowRule("11111111-1111-4111-8111-1111111111a1", { contentPolicy: { allowUrls: false } }),
    ]);
    const out = await propose({ text }, nonce);
    expect(out.kind).toBe("policy_denied");
    if (out.kind !== "policy_denied") throw new Error(`got ${out.kind}`);
    expect(out.code).toBe("POLICY_X_URL_FORBIDDEN");
    const b = await bindingRow(out.intentId);
    expect(b.status).not.toBe("stub_succeeded");
  });

  test("contentPolicy allowUrls=false: a plain post is allowed", async () => {
    await seed([
      allowRule("11111111-1111-4111-8111-1111111111a1", { contentPolicy: { allowUrls: false } }),
    ]);
    const out = await propose({ text: "gm, no links here" }, "plainok1");
    expect(out.kind).toBe("allowed");
    if (out.kind !== "allowed") throw new Error(`got ${out.kind}`);
    expect(out.stub.status).toBe("stub_succeeded");
  });

  test("replyPolicy summoned-only: an un-summoned reply is policy_denied (upstream-403 class, NOT outcome_unknown)", async () => {
    await seed([
      allowRule("11111111-1111-4111-8111-1111111111b2", { replyPolicy: { mode: "summoned-only" } }),
    ]);
    const out = await propose(
      { text: "thanks for the mention!", replyToTweetId: "1750000000000000000", summoned: false },
      "unsummon1",
    );
    expect(out.kind).toBe("policy_denied");
    if (out.kind !== "policy_denied") throw new Error(`got ${out.kind}`);
    // The Feb-2026 anti-spam denial is a CLEAR failed outcome with a stable code,
    // never a fabricated allow and never outcome_unknown.
    expect(out.code).toBe("POLICY_X_REPLY_NOT_SUMMONED");
    const b = await bindingRow(out.intentId);
    expect(b.status).not.toBe("stub_succeeded");
  });

  test("replyPolicy summoned-only: a caller-asserted summon fails closed without attestation", async () => {
    await seed([
      allowRule("11111111-1111-4111-8111-1111111111b2", { replyPolicy: { mode: "summoned-only" } }),
    ]);
    const out = await propose(
      { text: "thanks for the mention!", replyToTweetId: "1750000000000000000", summoned: true },
      "summon001",
    );
    expect(out.kind).toBe("policy_denied");
    if (out.kind !== "policy_denied") throw new Error(`got ${out.kind}`);
    expect(out.code).toBe("POLICY_INPUT_UNAVAILABLE");
    const b = await bindingRow(out.intentId);
    expect(b.status).not.toBe("stub_succeeded");
  });

  test("replyPolicy summoned-only accepts exact authenticated adapter provenance", async () => {
    await seed([
      allowRule("11111111-1111-4111-8111-1111111111b2", { replyPolicy: { mode: "summoned-only" } }),
    ]);
    const seedStr = "summon-attested";
    const sourcePostId = "1750000000000000000";
    const attestation = signedSummonAttestation(seedStr, sourcePostId);
    const out = await propose(
      { text: "thanks for the mention!", replyToTweetId: sourcePostId, summoned: true },
      seedStr,
      attestation,
    );
    expect(out.kind).toBe("allowed");
    if (out.kind !== "allowed") throw new Error(`got ${out.kind}`);
    const b = await bindingRow(out.intentId);
    expect(b.requestEnvelope.xSummonAttestationDigest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(b.safeSummary.xSummonAttestation).toEqual(attestation);
    expect(JSON.stringify(b)).not.toContain("thanks for the mention!");
    const auditRows = await getDb()
      .select()
      .from(providerActionAuditOutbox)
      .where(eq(providerActionAuditOutbox.intentId, out.intentId));
    expect(
      auditRows.some(
        (row) =>
          (row.metadata as Record<string, unknown>).xSummonAttestationDigest ===
          b.requestEnvelope.xSummonAttestationDigest,
      ),
    ).toBe(true);

    const [operation] = await getDb()
      .select()
      .from(providerOperations)
      .where(eq(providerOperations.id, P.OP_URL_DENY));

    const digestMismatch = await providerActionService.evaluateApprovedExecution({
      tenantId: P.TENANT,
      workspaceId: P.WORKSPACE,
      actorAgentId: P.AGENT,
      operation,
      intentId: b.intentId,
      requestHash: b.requestHash,
      actionDigest: b.actionDigest,
      canonicalActionBytes: new Uint8Array(b.canonicalActionBytes),
      safeSummary: b.safeSummary,
      expectedXSummonAttestationDigest: `sha256:${"0".repeat(64)}`,
      matchedGrantIds: b.matchedGrantIds,
      priorGeneration: 1,
      idempotencyKeyHash: b.idempotencyKeyHash,
    });
    expect(digestMismatch).toEqual({
      ok: false,
      code: "APPROVAL_ACTION_INTEGRITY_FAILED",
      httpStatus: 409,
    });

    __setProviderPolicyClockForTests(() => new Date(Date.parse(attestation.expiresAt) + 1));
    try {
      const resumed = await providerActionService.evaluateApprovedExecution({
        tenantId: P.TENANT,
        workspaceId: P.WORKSPACE,
        actorAgentId: P.AGENT,
        operation,
        intentId: b.intentId,
        requestHash: b.requestHash,
        actionDigest: b.actionDigest,
        canonicalActionBytes: new Uint8Array(b.canonicalActionBytes),
        safeSummary: b.safeSummary,
        expectedXSummonAttestationDigest: b.requestEnvelope.xSummonAttestationDigest,
        matchedGrantIds: b.matchedGrantIds,
        priorGeneration: 1,
        idempotencyKeyHash: b.idempotencyKeyHash,
      });
      expect(resumed.ok).toBe(false);
      if (resumed.ok) throw new Error("stale summon provenance unexpectedly passed resume");
      expect(resumed.code).toBe("APPROVAL_SUMMON_ATTESTATION_INVALID");
    } finally {
      __setProviderPolicyClockForTests(null);
    }
  });

  test("summon provenance fails closed when replayed across a source post or retry identity", async () => {
    await seed([
      allowRule("11111111-1111-4111-8111-1111111111b2", { replyPolicy: { mode: "summoned-only" } }),
    ]);
    const attestation = signedSummonAttestation("attested-original", "1750000000000000000");
    const postReplay = await propose(
      { text: "reply", replyToTweetId: "1750000000000000001", summoned: true },
      "attested-original",
      attestation,
    );
    expect(postReplay.kind).toBe("policy_denied");
    const retryReplay = await propose(
      { text: "reply", replyToTweetId: "1750000000000000000", summoned: true },
      "attested-other-key",
      attestation,
    );
    expect(retryReplay.kind).toBe("policy_denied");
  });

  test("summon provenance conflicts when a retry key is rebound to different signed evidence", async () => {
    await seed([
      allowRule("11111111-1111-4111-8111-1111111111b2", { replyPolicy: { mode: "summoned-only" } }),
    ]);
    const retryKey = "attested-rebind";
    const sourcePostId = "1750000000000000000";
    const firstAttestation = signedSummonAttestation(retryKey, sourcePostId);
    const first = await propose(
      { text: "reply", replyToTweetId: sourcePostId, summoned: true },
      retryKey,
      firstAttestation,
    );
    expect(first.kind).toBe("allowed");

    const reboundAttestation = {
      ...firstAttestation,
      attestedAt: new Date(Date.parse(firstAttestation.attestedAt) + 1).toISOString(),
      expiresAt: new Date(Date.parse(firstAttestation.expiresAt) + 1).toISOString(),
    };
    reboundAttestation.signature = sign(
      null,
      Buffer.from(xSummonAttestationSignatureInput(reboundAttestation), "utf8"),
      summonKeyPair.privateKey,
    ).toString("base64url");
    expect(reboundAttestation.signature).not.toBe(firstAttestation.signature);

    const replay = await propose(
      { text: "reply", replyToTweetId: sourcePostId, summoned: true },
      retryKey,
      reboundAttestation,
    );
    expect(replay).toEqual({
      kind: "replay_conflict",
      code: "REPLAY_IDEMPOTENCY_CONFLICT",
      httpStatus: 409,
    });
  });

  test("policy-input replay identity: exact summoned replay returns the original outcome", async () => {
    await seed([
      allowRule("11111111-1111-4111-8111-1111111111b2", { replyPolicy: { mode: "summoned-only" } }),
    ]);
    const args = {
      text: "thanks for the mention!",
      replyToTweetId: "1750000000000000000",
      summoned: true,
    };
    const first = await propose(args, "summon-idem-exact");
    expect(first.kind).toBe("policy_denied");
    if (first.kind !== "policy_denied") throw new Error(`got ${first.kind}`);

    const replay = await propose(args, "summon-idem-exact");
    expect(replay.kind).toBe("policy_denied");
    if (replay.kind !== "policy_denied") throw new Error(`got ${replay.kind}`);
    expect(replay.intentId).toBe(first.intentId);

    const binding = await bindingRow(first.intentId);
    const envelope = binding.requestEnvelope as Record<string, unknown>;
    const build = buildXAction(OP_TWEET as never, args);
    expect(envelope.policyInputDigest).toBe(computeProviderPolicyInputDigest(build.policyArgs));
    // Only the digest is persisted in the replay envelope: no policy args or
    // raw tweet text cross this durability boundary.
    expect(envelope).not.toHaveProperty("policyArgs");
    expect(JSON.stringify(envelope)).not.toContain(args.text);
  });

  test.each([
    ["denied false -> allowed true", false, true, "summon-idem-danger"],
    ["allowed true -> denied false", true, false, "summon-idem-benign"],
  ])("policy-input replay identity conflicts on %s with the same outbound action", async (_case, firstSummoned, replaySummoned, key) => {
    await seed([
      allowRule("11111111-1111-4111-8111-1111111111b2", {
        replyPolicy: { mode: "summoned-only" },
      }),
    ]);
    const base = {
      text: "thanks for the mention!",
      replyToTweetId: "1750000000000000000",
    };
    const firstBuild = buildXAction(OP_TWEET as never, {
      ...base,
      summoned: firstSummoned,
    });
    const replayBuild = buildXAction(OP_TWEET as never, {
      ...base,
      summoned: replaySummoned,
    });
    // `summoned` remains policy-only: outbound canonical bytes/digest are
    // identical, while the separate replay identity is intentionally not.
    expect(computeXActionDigest(firstBuild.action)).toBe(computeXActionDigest(replayBuild.action));
    expect(computeProviderPolicyInputDigest(firstBuild.policyArgs)).not.toBe(
      computeProviderPolicyInputDigest(replayBuild.policyArgs),
    );

    const first = await propose({ ...base, summoned: firstSummoned }, key);
    expect(first.kind).toBe("policy_denied");
    const replay = await propose({ ...base, summoned: replaySummoned }, key);
    expect(replay).toEqual({
      kind: "replay_conflict",
      code: "REPLAY_IDEMPOTENCY_CONFLICT",
      httpStatus: 409,
    });
  });

  test("contentPolicy blockedPatterns: a blocked-pattern post is policy_denied via in-memory policyText", async () => {
    await seed([
      allowRule("11111111-1111-4111-8111-1111111111c3", {
        contentPolicy: { blockedPatterns: ["[Aa]irdrop"] },
      }),
    ]);
    const out = await propose({ text: "free Airdrop, click now" }, "blocked01");
    expect(out.kind).toBe("policy_denied");
    if (out.kind !== "policy_denied") throw new Error(`got ${out.kind}`);
    expect(out.code).toBe("POLICY_X_CONTENT_BLOCKED");
  });

  test("contentPolicy blockedPatterns: a clean post is allowed (text reached composer, never persisted)", async () => {
    await seed([
      allowRule("11111111-1111-4111-8111-1111111111c3", {
        contentPolicy: { blockedPatterns: ["[Aa]irdrop"] },
      }),
    ]);
    const out = await propose({ text: "just vibing today" }, "clean0001");
    expect(out.kind).toBe("allowed");
    if (out.kind !== "allowed") throw new Error(`got ${out.kind}`);
    // The persisted binding carries only digests/hashes, never the tweet text.
    const b = await bindingRow(out.intentId);
    expect(JSON.stringify(b)).not.toContain("vibing");
  });

  test.each([
    ["bare IPv4", "read 8.8.8.8/x", "escalip1"],
    ["zero-width split TLD", "read evil.c\u200Bom", "escalzw1"],
  ])("URL pricing signal and approval escalation cover %s", async (_case, text, nonce) => {
    const build = buildXAction(OP_TWEET as never, { text });
    expect(build.policyArgs.hasUrl).toBe(true);
    expect(estimateXPostMicros(build.policyArgs.hasUrl === true)).toBe(
      X_POST_PRICE_TABLE_V1.urlMicros,
    );
    expect(X_POST_PRICE_TABLE_V1.urlMicros).toBe(200_000);

    await seed([
      allowRule("11111111-1111-4111-8111-1111111111d4", {
        contentPolicy: { allowUrls: true },
        escalation: { urlPostRequiresApproval: true },
      }),
    ]);
    const out = await propose({ text }, nonce);
    expect(out.kind).toBe("approval_required");
  });

  test("control stripping changes only hasUrl, never durable canonical or request identity", async () => {
    const text = "h\u200Btt\u2060ps://e\u202Evil.c\u00ADom/x";
    const build = buildXAction(OP_TWEET as never, { text });
    await seed([
      allowRule("11111111-1111-4111-8111-1111111111d4", {
        contentPolicy: { allowUrls: true },
        escalation: { urlPostRequiresApproval: true },
      }),
    ]);

    const out = await propose({ text }, "digest01");
    expect(out.kind).toBe("approval_required");
    if (out.kind !== "approval_required") throw new Error(`got ${out.kind}`);
    const b = await bindingRow(out.intentId);
    const expectedBytes = xCanonicalActionBytes(build.action);
    const expectedDigest = computeXActionDigest(build.action);

    expect(build.policyText).toBe(text);
    expect(build.action.canonicalBody).toEqual({ text });
    expect(Buffer.from(b.canonicalActionBytes).toString("utf8")).toBe(expectedBytes);
    expect(b.actionDigest).toBe(expectedDigest);
    expect(b.requestEnvelope.actionDigest).toBe(expectedDigest);
    expect(b.requestHash).toBe(sha256HexPrefixed(jcsStringify(b.requestEnvelope)));
  });

  test("fail-closed: a spendPolicy rule with unwired accumulated-spend input denies POLICY_INPUT_UNAVAILABLE", async () => {
    await seed([
      allowRule("11111111-1111-4111-8111-1111111111e5", {
        spendPolicy: { maxSpendMicros: 1_000_000 },
      }),
    ]);
    const out = await propose({ text: "plain post under a spend cap" }, "spendfc01");
    expect(out.kind).toBe("policy_denied");
    if (out.kind !== "policy_denied") throw new Error(`got ${out.kind}`);
    expect(out.code).toBe("POLICY_INPUT_UNAVAILABLE");
  });
});
