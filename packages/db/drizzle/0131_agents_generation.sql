-- Agent incarnation and modification generation (#966).
--
-- agents.generation is assigned by the database from one sequence on every
-- INSERT and on every UPDATE, including an UPDATE that changes nothing. It is
-- therefore unique per row version across the whole table and never reused:
--   * a row deleted and recreated under the same id gets a new value, even
--     when every other column is identical;
--   * any modification of a row gets a new value.
-- A caller that recorded a generation earlier (the encrypted key import
-- session issued by /import/init) compares it on the row it later locks and
-- refuses on any difference.
--
-- Callers cannot choose the value. The BEFORE INSERT OR UPDATE trigger
-- overwrites whatever the statement supplied with nextval. One trigger covers
-- both paths on purpose: GENERATED ALWAYS AS IDENTITY would protect INSERT
-- but an identity column cannot express "advance on every UPDATE", so the
-- UPDATE path needs a trigger either way, and a single mechanism has a single
-- behavior to verify. The column default exists so that the backfill and any
-- insert that omits the column satisfy NOT NULL before the trigger runs; the
-- value it draws is discarded by the trigger (sequence gaps are harmless).
--
-- The trigger function is SECURITY INVOKER, so the role that runs the INSERT
-- or UPDATE needs USAGE on the sequence. This migration grants nothing. The
-- operator bootstrap (scripts/postgres/rls-bootstrap.sql) already grants
-- USAGE and SELECT on ALL public sequences to the application role, which is
-- the only non-owner role with INSERT or UPDATE on agents, and activation
-- expects exactly that pair for every public sequence. The documented deploy
-- chain re-applies the bootstrap after the final migration and before the API
-- starts; until it has run, application writes to agents fail closed with a
-- permission error on the sequence. No table, policy or row level security
-- setting changes.
CREATE SEQUENCE IF NOT EXISTS "agents_generation_seq" AS bigint;--> statement-breakpoint
-- Adding a column with a volatile default rewrites the table once and gives
-- every existing row its own value (the backfill).
ALTER TABLE "agents"
  ADD COLUMN IF NOT EXISTS "generation" bigint NOT NULL
  DEFAULT nextval('agents_generation_seq'::regclass);--> statement-breakpoint
ALTER SEQUENCE "agents_generation_seq" OWNED BY "agents"."generation";--> statement-breakpoint
CREATE OR REPLACE FUNCTION public.steward_assign_agent_generation()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog
AS $$
BEGIN
  NEW.generation := nextval('public.agents_generation_seq'::regclass);
  RETURN NEW;
END
$$;--> statement-breakpoint
REVOKE ALL ON FUNCTION public.steward_assign_agent_generation() FROM PUBLIC;--> statement-breakpoint
DROP TRIGGER IF EXISTS agents_assign_generation ON public.agents;--> statement-breakpoint
CREATE TRIGGER agents_assign_generation
BEFORE INSERT OR UPDATE ON public.agents
FOR EACH ROW EXECUTE FUNCTION public.steward_assign_agent_generation();
