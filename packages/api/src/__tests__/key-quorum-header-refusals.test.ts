/**
 * Header-level refusals for P-256 key-quorum requests. The nested threshold
 * rules are covered by authorization-keys.test.ts.
 */
import { afterAll, beforeAll, describe, expect, it, setDefaultTimeout } from "bun:test";
import { randomUUID } from "node:crypto";
import { generateP256KeyPair, signP256 } from "@stwd/auth";
import { agentKeyQuorums, agentSigners, agents, closeDb, getDb, tenants } from "@stwd/db";
import { createPGLiteDb, setPGLiteOverride } from "@stwd/db/pglite";
import { Hono } from "hono";
import {
  authorizationSignature,
  buildAuthorizationCanonicalString,
} from "../middleware/authorization-signature";
import type { AppVariables } from "../services/context";

setDefaultTimeout(60_000);

const TENANT = "quorum-header-a";
const OTHER_TENANT = "quorum-header-b";
const AGENT = "quorum-header-agent";
const SIBLING = "quorum-header-sibling";
const BODY = JSON.stringify({ message: "hello" });

type Quorum = { id: string; status?: string; permissions?: string[] };
const active: Quorum = { id: randomUUID() };
const paused: Quorum = { id: randomUUID(), status: "paused" };
const revoked: Quorum = { id: randomUUID(), status: "revoked" };
const readOnly: Quorum = { id: randomUUID(), permissions: ["read_only"] };

type KeyPair = Awaited<ReturnType<typeof generateP256KeyPair>>;
const members: Array<{ id: string; keys: KeyPair }> = [];
let app: Hono<{ Variables: AppVariables }>;
let handled = 0;

const savedPgliteMemory = process.env.STEWARD_PGLITE_MEMORY;

beforeAll(async () => {
  process.env.STEWARD_PGLITE_MEMORY = "true";
  const { db, client } = await createPGLiteDb("memory://");
  setPGLiteOverride(db, async () => {
    await client.close();
  });
  for (const id of [TENANT, OTHER_TENANT]) {
    await getDb()
      .insert(tenants)
      .values({ id, name: id, apiKeyHash: `hash-${id}` });
  }
  for (const id of [AGENT, SIBLING]) {
    await getDb().insert(agents).values({
      id,
      tenantId: TENANT,
      name: id,
      walletAddress: "0x1234567890123456789012345678901234567890",
    });
  }
  for (let index = 0; index < 2; index += 1) {
    const member = { id: randomUUID(), keys: await generateP256KeyPair() };
    members.push(member);
    await getDb()
      .insert(agentSigners)
      .values({
        id: member.id,
        tenantId: TENANT,
        agentId: AGENT,
        signerType: "quorum_member",
        subjectType: "wallet",
        subjectId: member.id,
        keyType: "p256",
        publicKey: member.keys.publicKeySpkiBase64,
        permissions: ["sign_message"],
      });
  }
  for (const { id, status = "active", permissions = ["sign_message"] } of [
    active,
    paused,
    revoked,
    readOnly,
  ]) {
    await getDb()
      .insert(agentKeyQuorums)
      .values({
        id,
        tenantId: TENANT,
        agentId: AGENT,
        name: id,
        threshold: 2,
        memberSignerIds: members.map((member) => member.id),
        permissions,
        status,
      });
  }

  app = new Hono<{ Variables: AppVariables }>();
  app.use("*", authorizationSignature({ required: true, secrets: ["unused-hmac-secret"] }));
  app.post("/vault/:agentId/sign-message", (c) => {
    handled += 1;
    return c.json({ ok: true });
  });
});

afterAll(async () => {
  await closeDb();
  if (savedPgliteMemory === undefined) delete process.env.STEWARD_PGLITE_MEMORY;
  else process.env.STEWARD_PGLITE_MEMORY = savedPgliteMemory;
});

async function request({
  quorumId = active.id,
  tenantId = TENANT,
  agentId = AGENT,
  signers = members,
  credentials,
}: {
  quorumId?: string;
  tenantId?: string;
  agentId?: string;
  signers?: typeof members;
  credentials?: null;
} = {}) {
  const path = `/vault/${agentId}/sign-message`;
  const timestamp = String(Math.floor(Date.now() / 1000));
  const idempotencyKey = randomUUID();
  const canonical = await buildAuthorizationCanonicalString({
    method: "POST",
    url: path,
    tenantId,
    quorumId,
    timestamp,
    idempotencyKey,
    body: BODY,
  });
  const signed = await Promise.all(
    signers.map(async ({ id, keys }) => ({
      signerId: id,
      signature: await signP256(keys.privateKey, canonical),
    })),
  );
  const before = handled;
  const res = await app.request(path, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-steward-tenant": tenantId,
      "x-steward-key-quorum-id": quorumId,
      ...(credentials === null
        ? {}
        : { "x-steward-key-quorum-credentials": JSON.stringify(signed) }),
      "x-steward-request-timestamp": timestamp,
      "idempotency-key": idempotencyKey,
      "x-steward-signature": `p256=${signed[0]?.signature}`,
    },
    body: BODY,
  });
  const body = (await res.json()) as { error?: string };
  return { status: res.status, error: body.error, reachedRoute: handled > before };
}

const refusal = (status: number, error: string) => ({ status, error, reachedRoute: false });

describe("key quorum request headers", () => {
  it("accepts two distinct valid signatures", async () => {
    expect(await request()).toEqual({ status: 200, error: undefined, reachedRoute: true });
  });

  it("refuses one signer presented twice", async () => {
    const [first] = members;
    expect(await request({ signers: [first!, first!] })).toEqual(
      refusal(400, "Key quorum credentials must use unique signer ids"),
    );
  });

  it("refuses a request without quorum credentials", async () => {
    expect(await request({ credentials: null })).toEqual(
      refusal(403, "Key quorum signing requires X-Steward-Key-Quorum-Credentials"),
    );
  });

  it("refuses paused, revoked and unknown quorums", async () => {
    for (const quorumId of [paused.id, revoked.id, randomUUID()]) {
      expect(await request({ quorumId })).toEqual(refusal(403, "Invalid or inactive key quorum"));
    }
  });

  it("refuses a quorum that belongs to another agent or tenant", async () => {
    expect(await request({ agentId: SIBLING })).toEqual(
      refusal(403, "Invalid or inactive key quorum"),
    );
    expect(await request({ tenantId: OTHER_TENANT })).toEqual(
      refusal(403, "Invalid or inactive key quorum"),
    );
  });

  it("refuses a quorum without the permission, even when its members have it", async () => {
    expect(await request({ quorumId: readOnly.id })).toEqual(
      refusal(403, "Key quorum lacks sign_message permission"),
    );
  });
});
