-- PostgreSQL 18: Drizzle applies pending migrations in one transaction.
-- Compare phase as text below: the new enum literal is unsafe until commit.
ALTER TYPE spend_attempt_phase ADD VALUE 'acknowledged';
--> statement-breakpoint
-- In-row evidence shares the attempt's RLS, FK, grants and CAS. The original
-- signed_hash is the entire lineage until replacement is specified.
ALTER TABLE spend_attempts
  ADD COLUMN ack_key text,
  ADD COLUMN ack_provider text,
  ADD COLUMN ack_observed_at timestamptz,
  DROP CONSTRAINT spend_attempt_shape,
  ADD CONSTRAINT spend_attempt_shape CHECK (
    (phase = 'admitted' AND version = 0 OR phase = 'prepared' AND version = 1 OR
     phase IN ('dispatch_committed','cancelled') AND version = 2 OR
     phase::text = 'acknowledged' AND version = 3)
    AND (reservation_ref IS NULL) = (phase = 'cancelled')
    AND (signed_hash IS NULL) = (phase = 'admitted')
    AND (nonce_owner IS NOT NULL) = (phase::text IN ('prepared','dispatch_committed','acknowledged'))
    AND (nonce_owner IS NULL OR nonce_owner = id)
    AND (dispatch_owner IS NOT NULL) = (phase::text IN ('dispatch_committed','acknowledged'))
    AND charge_id IS NOT DISTINCT FROM CASE WHEN phase::text IN ('dispatch_committed','acknowledged') THEN id END
    AND (dispatch_owner IS NULL OR (dispatch_owner = lease_owner AND
         (phase::text = 'acknowledged' OR last_actor = dispatch_owner)))
    AND (ack_key IS NOT NULL) = (phase::text = 'acknowledged')
    AND (ack_provider IS NOT NULL) = (phase::text = 'acknowledged')
    AND (ack_observed_at IS NOT NULL) = (phase::text = 'acknowledged')
    AND (ack_key IS NULL OR (btrim(ack_key) <> '' AND octet_length(ack_key) <= 256))
    AND (ack_provider IS NULL OR (btrim(ack_provider) <> '' AND octet_length(ack_provider) <= 64))
    AND btrim(last_actor) <> '' AND btrim(lease_owner) <> ''
    AND (reservation_ref IS NULL OR btrim(reservation_ref) <> '')
    AND (signed_hash IS NULL OR btrim(signed_hash) <> '')
  );
CREATE UNIQUE INDEX spend_attempt_ack_key ON spend_attempts(tenant_id, ack_provider, ack_key);
--> statement-breakpoint
-- No T5/T6 yet. Freeze acknowledged rows against UPDATE, including changes
-- to the hash, attribution or nonce. Tenant lifecycle guards fence deletion.
CREATE FUNCTION steward_guard_spend_ack() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
  IF OLD.ack_key IS NOT NULL AND NEW IS DISTINCT FROM OLD THEN
    RAISE EXCEPTION 'Immutable dispatch acknowledgement' USING ERRCODE = '23514',
      CONSTRAINT = 'spend_attempt_ack_immutable';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER spend_attempt_ack_immutable AFTER UPDATE ON spend_attempts
  FOR EACH ROW EXECUTE FUNCTION steward_guard_spend_ack();
