-- Typed delegation grantor (O1).
--
-- delegation_grants.grantor_id alone does not identify a principal: the tenant
-- API key acts as the literal 'api-key', users act as their uuid, and agents
-- act as their (possibly caller-chosen) agent id. An agent whose id equals one
-- of those strings collided with that principal in the revoke check. This
-- migration records the principal type next to the id so that comparisons can
-- require both.
--
-- Backfill rule, per existing row:
--   1. Evidence: the delegation service appends exactly one
--      'delegation.grant.create' audit event per grant in the same transaction
--      as the insert, with resource_type 'delegation_grant', resource_id the
--      grant id, and the creating actor's actor_type and actor_id. The create
--      events of each (tenant_id, resource_id) group are judged as a whole,
--      before any filtering: the group is evidence only when every event in
--      it carries the same known actor_type and the same non-null actor_id,
--      and that actor_id equals the row's grantor_id. Any null actor_id,
--      unknown actor_type, or disagreement disqualifies the whole group.
--   2. No evidence (audit rows pruned, archived, or disqualified): the row is
--      never typed 'agent'. grantor_id 'api-key' becomes 'api-key' (the only
--      non-agent principal that writes that literal); any other id becomes
--      'user'. A genuine agent-issued child typed this way loses only the
--      direct-grantor revoke shortcut; the issuing agent held the parent, so
--      the ancestor walk and every tenant principal can still revoke it.
-- The SQL trusts the audit rows as stored; it does not re-verify the chain.
--
-- Cost and locks. The migrator applies all pending migrations in one
-- transaction, so every lock below is held until that transaction commits;
-- splitting statements or NOT VALID / VALIDATE would not shorten it. The
-- backfill is therefore one set-wise pass: the create events are aggregated
-- once (an index scan on audit_events_action_idx), hash-joined to the grants,
-- and applied in a single UPDATE. No index is added to audit_events.
--   ADD COLUMN (nullable, no default): ACCESS EXCLUSIVE, catalog only.
--   UPDATE: ROW EXCLUSIVE on delegation_grants, ACCESS SHARE on audit_events.
--   SET NOT NULL and ADD CONSTRAINT CHECK: ACCESS EXCLUSIVE, one scan each of
--   delegation_grants.
-- No policy, grant, or row level security setting changes.
ALTER TABLE "delegation_grants" ADD COLUMN IF NOT EXISTS "grantor_type" varchar(16);--> statement-breakpoint
WITH "create_evidence" AS (
  SELECT
    event.tenant_id,
    event.resource_id,
    min(event.actor_type) AS actor_type,
    min(event.actor_id) AS actor_id,
    bool_and(
      event.actor_id IS NOT NULL
      AND event.actor_type IN ('agent', 'api-key', 'user', 'system')
    ) AS all_well_formed,
    count(DISTINCT event.actor_type) AS actor_types,
    count(DISTINCT event.actor_id) AS actor_ids
  FROM "audit_events" AS event
  WHERE event.action = 'delegation.grant.create'
    AND event.resource_type = 'delegation_grant'
  GROUP BY event.tenant_id, event.resource_id
),
"typed" AS (
  SELECT
    grant_row.tenant_id,
    grant_row.id,
    CASE
      WHEN evidence.all_well_formed
        AND evidence.actor_types = 1
        AND evidence.actor_ids = 1
        AND evidence.actor_id = grant_row.grantor_id
        THEN evidence.actor_type
      WHEN grant_row.grantor_id = 'api-key' THEN 'api-key'
      ELSE 'user'
    END AS grantor_type
  FROM "delegation_grants" AS grant_row
  LEFT JOIN "create_evidence" AS evidence
    ON evidence.tenant_id = grant_row.tenant_id
    AND evidence.resource_id = grant_row.id::text
  WHERE grant_row.grantor_type IS NULL
)
UPDATE "delegation_grants" AS target
SET "grantor_type" = typed.grantor_type
FROM "typed"
WHERE target.tenant_id = typed.tenant_id
  AND target.id = typed.id
  AND target.grantor_type IS NULL;--> statement-breakpoint
ALTER TABLE "delegation_grants" ALTER COLUMN "grantor_type" SET NOT NULL;--> statement-breakpoint
ALTER TABLE "delegation_grants" DROP CONSTRAINT IF EXISTS "delegation_grants_grantor_type_chk";--> statement-breakpoint
ALTER TABLE "delegation_grants" ADD CONSTRAINT "delegation_grants_grantor_type_chk"
  CHECK ("grantor_type" IN ('agent', 'api-key', 'user', 'system'));
