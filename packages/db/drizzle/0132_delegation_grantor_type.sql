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
--      grant id, and the creating actor's actor_type and actor_id. When the
--      tenant's audit rows for that grant name exactly one known actor_type
--      and their actor_id equals grantor_id, that type is used.
--   2. No unambiguous evidence (audit rows pruned, archived, or conflicting):
--      the row is never typed 'agent'. grantor_id 'api-key' becomes 'api-key'
--      (the only non-agent principal that writes that literal); any other id
--      becomes 'user'. A genuine agent-issued child typed this way loses only
--      the direct-grantor revoke shortcut; the issuing agent held the parent,
--      so the ancestor walk and every tenant principal can still revoke it.
-- The backfill reads audit_events and writes only grantor_type. No policy,
-- grant, or row level security setting changes.
ALTER TABLE "delegation_grants" ADD COLUMN IF NOT EXISTS "grantor_type" varchar(16);--> statement-breakpoint
UPDATE "delegation_grants" AS grant_row
SET "grantor_type" = COALESCE(
  (
    SELECT min(event.actor_type)
    FROM "audit_events" AS event
    WHERE event.tenant_id = grant_row.tenant_id
      AND event.action = 'delegation.grant.create'
      AND event.resource_type = 'delegation_grant'
      AND event.resource_id = grant_row.id::text
      AND event.actor_id = grant_row.grantor_id
      AND event.actor_type IN ('agent', 'api-key', 'user', 'system')
    HAVING count(DISTINCT event.actor_type) = 1
  ),
  CASE WHEN grant_row.grantor_id = 'api-key' THEN 'api-key' ELSE 'user' END
)
WHERE grant_row.grantor_type IS NULL;--> statement-breakpoint
ALTER TABLE "delegation_grants" ALTER COLUMN "grantor_type" SET NOT NULL;--> statement-breakpoint
ALTER TABLE "delegation_grants" DROP CONSTRAINT IF EXISTS "delegation_grants_grantor_type_chk";--> statement-breakpoint
ALTER TABLE "delegation_grants" ADD CONSTRAINT "delegation_grants_grantor_type_chk"
  CHECK ("grantor_type" IN ('agent', 'api-key', 'user', 'system'));
