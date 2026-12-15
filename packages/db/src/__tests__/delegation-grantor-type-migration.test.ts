import { afterAll, beforeAll, describe, expect, setDefaultTimeout, test } from "bun:test";
import { readFileSync } from "node:fs";
import type { PGlite } from "@electric-sql/pglite";
import { createPGLiteDb } from "../pglite";

setDefaultTimeout(120_000);

const migration = readFileSync(
  new URL("../../drizzle/0132_delegation_grantor_type.sql", import.meta.url),
  "utf8",
);
const statements = migration
  .split("--> statement-breakpoint")
  .map((statement) => statement.trim())
  .filter(Boolean);

const G = {
  apiKeyAudited: "00000000-0000-4000-8000-0000000000a1",
  agentAudited: "00000000-0000-4000-8000-0000000000a2",
  userAudited: "00000000-0000-4000-8000-0000000000a3",
  apiKeyNoAudit: "00000000-0000-4000-8000-0000000000b1",
  agentNoAudit: "00000000-0000-4000-8000-0000000000b2",
  agentNamedApiKey: "00000000-0000-4000-8000-0000000000b3",
  conflicting: "00000000-0000-4000-8000-0000000000b4",
  mismatchedActor: "00000000-0000-4000-8000-0000000000b5",
  foreignAudit: "00000000-0000-4000-8000-0000000000b6",
  mixedOtherActor: "00000000-0000-4000-8000-0000000000e1",
  mixedNullActor: "00000000-0000-4000-8000-0000000000e2",
  mixedUnknownType: "00000000-0000-4000-8000-0000000000e3",
  mixedApiKeyAgent: "00000000-0000-4000-8000-0000000000e4",
  duplicateAgreeing: "00000000-0000-4000-8000-0000000000e5",
} as const;
const USER = "00000000-0000-4000-8000-00000000c001";

let client: PGlite;
let seq = 0;

async function grant(id: string, grantorId: string, parent: string | null = null) {
  await client.query(
    `INSERT INTO delegation_grants
       (id, tenant_id, parent_grant_id, root_grant_id, grantor_id, grantee_id, beneficiary_id,
        resource_scope, depth, max_depth, can_delegate)
     VALUES ($1, 'tg', $2, $3, $4, 'agent-x', 'agent-x', '{"operations":["sign"]}'::jsonb,
             $5, 3, true)`,
    [id, parent, parent ?? id, grantorId, parent ? 1 : 0],
  );
}

async function auditCreate(
  tenant: string,
  grantId: string,
  actorType: string,
  actorId: string | null,
) {
  seq += 1;
  await client.query(
    `INSERT INTO audit_events
       (tenant_id, seq, prev_hash, hmac, actor_type, actor_id, action, resource_type, resource_id)
     VALUES ($1, $2, '\\x00'::bytea, '\\x00'::bytea, $3, $4, 'delegation.grant.create',
             'delegation_grant', $5)`,
    [tenant, seq, actorType, actorId, grantId],
  );
}

describe("delegation grantor type migration (0132)", () => {
  beforeAll(async () => {
    ({ client } = await createPGLiteDb("memory://"));
    await client.exec(`
      INSERT INTO tenants(id, name, api_key_hash) VALUES ('tg', 'G', 'hg'), ('tf', 'F', 'hf');
    `);
    // Rewind the column so the migration runs against pre-0132 rows.
    await client.exec(`
      ALTER TABLE delegation_grants DROP CONSTRAINT delegation_grants_grantor_type_chk;
      ALTER TABLE delegation_grants DROP COLUMN grantor_type;
    `);
    await grant(G.apiKeyAudited, "api-key");
    await auditCreate("tg", G.apiKeyAudited, "api-key", "api-key");
    await grant(G.agentAudited, "agent-root", G.apiKeyAudited);
    await auditCreate("tg", G.agentAudited, "agent", "agent-root");
    await grant(G.userAudited, USER);
    await auditCreate("tg", G.userAudited, "user", USER);
    // Audit evidence pruned or archived.
    await grant(G.apiKeyNoAudit, "api-key");
    await grant(G.agentNoAudit, "agent-root", G.apiKeyAudited);
    // A real agent named "api-key" issued this child; evidence proves it.
    await grant(G.agentNamedApiKey, "api-key", G.apiKeyAudited);
    await auditCreate("tg", G.agentNamedApiKey, "agent", "api-key");
    // Two create events with different actor types: ambiguous.
    await grant(G.conflicting, "agent-root", G.apiKeyAudited);
    await auditCreate("tg", G.conflicting, "agent", "agent-root");
    await auditCreate("tg", G.conflicting, "user", "agent-root");
    // Audit actor id does not match the stored grantor id: not evidence.
    await grant(G.mismatchedActor, "agent-root", G.apiKeyAudited);
    await auditCreate("tg", G.mismatchedActor, "agent", "agent-other");
    // Evidence from another tenant's chain is ignored.
    await grant(G.foreignAudit, "agent-root", G.apiKeyAudited);
    await auditCreate("tf", G.foreignAudit, "agent", "agent-root");

    // Mixed groups: one event matches the grantor exactly, another in the
    // same group does not. The group as a whole is not evidence, so none of
    // these may be typed 'agent'.
    await grant(G.mixedOtherActor, "agent-root", G.apiKeyAudited);
    await auditCreate("tg", G.mixedOtherActor, "agent", "agent-root");
    await auditCreate("tg", G.mixedOtherActor, "agent", "agent-other");
    await grant(G.mixedNullActor, "agent-root", G.apiKeyAudited);
    await auditCreate("tg", G.mixedNullActor, "agent", "agent-root");
    await auditCreate("tg", G.mixedNullActor, "agent", null);
    await grant(G.mixedUnknownType, "agent-root", G.apiKeyAudited);
    await auditCreate("tg", G.mixedUnknownType, "agent", "agent-root");
    await auditCreate("tg", G.mixedUnknownType, "platform", "agent-root");
    await grant(G.mixedApiKeyAgent, "api-key", G.apiKeyAudited);
    await auditCreate("tg", G.mixedApiKeyAgent, "agent", "api-key");
    await auditCreate("tg", G.mixedApiKeyAgent, "agent", "agent-other");
    // Duplicate but unanimous evidence is still evidence.
    await grant(G.duplicateAgreeing, "agent-root", G.apiKeyAudited);
    await auditCreate("tg", G.duplicateAgreeing, "agent", "agent-root");
    await auditCreate("tg", G.duplicateAgreeing, "agent", "agent-root");

    for (const statement of statements) await client.exec(statement);
  });

  afterAll(async () => {
    await client.close();
  });

  test("types each legacy row from audit evidence, never guessing 'agent'", async () => {
    const rows = await client.query<{ id: string; grantor_type: string }>(
      `SELECT id, grantor_type FROM delegation_grants WHERE tenant_id = 'tg'`,
    );
    const byId = Object.fromEntries(rows.rows.map((row) => [row.id, row.grantor_type]));
    expect(byId).toEqual({
      [G.apiKeyAudited]: "api-key",
      [G.agentAudited]: "agent",
      [G.userAudited]: "user",
      [G.apiKeyNoAudit]: "api-key",
      [G.agentNoAudit]: "user",
      [G.agentNamedApiKey]: "agent",
      [G.conflicting]: "user",
      [G.mismatchedActor]: "user",
      [G.foreignAudit]: "user",
      [G.mixedOtherActor]: "user",
      [G.mixedNullActor]: "user",
      [G.mixedUnknownType]: "user",
      [G.mixedApiKeyAgent]: "api-key",
      [G.duplicateAgreeing]: "agent",
    });
  });

  test("the column is required and constrained to the principal union", async () => {
    await expect(
      client.query(
        `INSERT INTO delegation_grants
           (id, tenant_id, root_grant_id, grantor_id, grantee_id, beneficiary_id, resource_scope)
         VALUES ('00000000-0000-4000-8000-0000000000d1', 'tg', '00000000-0000-4000-8000-0000000000d1',
                 'x', 'y', 'y', '{}'::jsonb)`,
      ),
    ).rejects.toThrow();
    await expect(
      client.query(
        `INSERT INTO delegation_grants
           (id, tenant_id, root_grant_id, grantor_id, grantor_type, grantee_id, beneficiary_id,
            resource_scope)
         VALUES ('00000000-0000-4000-8000-0000000000d2', 'tg', '00000000-0000-4000-8000-0000000000d2',
                 'x', 'platform', 'y', 'y', '{}'::jsonb)`,
      ),
    ).rejects.toThrow();
  });

  test("re-running the migration is a no-op", async () => {
    for (const statement of statements) await client.exec(statement);
    const counts = await client.query<{ grantor_type: string; n: number }>(
      `SELECT grantor_type, count(*)::int AS n FROM delegation_grants GROUP BY 1 ORDER BY 1`,
    );
    expect(counts.rows).toEqual([
      { grantor_type: "agent", n: 3 },
      { grantor_type: "api-key", n: 3 },
      { grantor_type: "user", n: 8 },
    ]);
  });
});
