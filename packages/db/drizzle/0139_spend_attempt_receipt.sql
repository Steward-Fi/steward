-- PostgreSQL 18: Drizzle applies pending migrations in one transaction.
-- As in 0138, compare new labels only as phase::text until commit.
ALTER TYPE spend_attempt_phase ADD VALUE 'confirmed';
--> statement-breakpoint
ALTER TYPE spend_attempt_phase ADD VALUE 'reverted';
--> statement-breakpoint
-- T5 settles only the original lineage (signed_hash). Receipt evidence lives
-- in the row under its RLS, FK, grants and CAS. A settled transaction
-- consumed its nonce on chain, so the binding, charge identity and ACK stay.
-- No accounting, sponsorship, audit or webhook obligation is discharged here.
ALTER TABLE spend_attempts
  ADD COLUMN receipt_event_key text,
  ADD COLUMN receipt_block_number bigint,
  ADD COLUMN receipt_block_hash text,
  ADD COLUMN receipt_depth integer,
  ADD COLUMN receipt_status text,
  ADD COLUMN receipt_observed_at timestamptz,
  DROP CONSTRAINT spend_attempt_shape,
  ADD CONSTRAINT spend_attempt_shape CHECK (
    -- Exact version per path. T6 must relax these pins for lineage updates.
    (phase = 'admitted' AND version = 0 OR phase = 'prepared' AND version = 1 OR
     phase IN ('dispatch_committed','cancelled') AND version = 2 OR
     phase::text = 'acknowledged' AND version = 3 OR
     phase::text IN ('confirmed','reverted') AND version = CASE WHEN ack_key IS NULL THEN 3 ELSE 4 END)
    AND (reservation_ref IS NULL) = (phase = 'cancelled')
    AND (signed_hash IS NULL) = (phase = 'admitted')
    AND (nonce_owner IS NOT NULL) = (phase NOT IN ('admitted','cancelled'))
    AND (nonce_owner IS NULL OR nonce_owner = id)
    AND (dispatch_owner IS NOT NULL) = (phase NOT IN ('admitted','prepared','cancelled'))
    AND charge_id IS NOT DISTINCT FROM CASE WHEN phase NOT IN ('admitted','prepared','cancelled') THEN id END
    AND (dispatch_owner IS NULL OR (dispatch_owner = lease_owner AND
         (phase <> 'dispatch_committed' OR last_actor = dispatch_owner)))
    AND (ack_key IS NULL) = (ack_provider IS NULL)
    AND (ack_key IS NULL) = (ack_observed_at IS NULL)
    AND (ack_key IS NOT NULL OR phase::text <> 'acknowledged')
    AND (ack_key IS NULL OR phase::text IN ('acknowledged','confirmed','reverted'))
    AND (ack_key IS NULL OR (btrim(ack_key) <> '' AND octet_length(ack_key) <= 256))
    AND (ack_provider IS NULL OR (btrim(ack_provider) <> '' AND octet_length(ack_provider) <= 64))
    AND (receipt_event_key IS NOT NULL) = (phase::text IN ('confirmed','reverted'))
    AND (receipt_block_number IS NOT NULL) = (phase::text IN ('confirmed','reverted'))
    AND (receipt_block_hash IS NOT NULL) = (phase::text IN ('confirmed','reverted'))
    AND (receipt_depth IS NOT NULL) = (phase::text IN ('confirmed','reverted'))
    AND (receipt_observed_at IS NOT NULL) = (phase::text IN ('confirmed','reverted'))
    AND receipt_status IS NOT DISTINCT FROM CASE phase::text
      WHEN 'confirmed' THEN 'success' WHEN 'reverted' THEN 'reverted' END
    AND (receipt_event_key IS NULL OR (btrim(receipt_event_key) <> '' AND octet_length(receipt_event_key) <= 256))
    AND (receipt_block_hash IS NULL OR (btrim(receipt_block_hash) <> '' AND octet_length(receipt_block_hash) <= 128))
    AND (receipt_block_number IS NULL OR receipt_block_number >= 0)
    AND (receipt_depth IS NULL OR receipt_depth >= 1)
    AND btrim(last_actor) <> '' AND btrim(lease_owner) <> ''
    AND (reservation_ref IS NULL OR btrim(reservation_ref) <> '')
    AND (signed_hash IS NULL OR btrim(signed_hash) <> '')
  );
-- Tenant-scoped like the ACK key: one receipt event settles at most one
-- attempt per tenant, and B's key can neither block nor reveal A's.
CREATE UNIQUE INDEX spend_attempt_receipt_key ON spend_attempts(tenant_id, receipt_event_key);
--> statement-breakpoint
-- Replace the 0138 freeze in place (same trigger and function). An
-- acknowledged row may only settle; a settle (from either dispatched phase)
-- may change only phase, version, last_actor and receipt evidence. Settled
-- rows are fully frozen.
CREATE OR REPLACE FUNCTION steward_guard_spend_ack() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
DECLARE
  settle_columns text[] := ARRAY['phase','version','last_actor','receipt_event_key',
    'receipt_block_number','receipt_block_hash','receipt_depth','receipt_status','receipt_observed_at'];
BEGIN
  IF NEW IS NOT DISTINCT FROM OLD THEN
    RETURN NEW;
  END IF;
  IF OLD.receipt_event_key IS NOT NULL OR (NEW.receipt_event_key IS NOT NULL AND
      to_jsonb(NEW) - settle_columns IS DISTINCT FROM to_jsonb(OLD) - settle_columns) THEN
    RAISE EXCEPTION 'Immutable settled spend attempt' USING ERRCODE = '23514',
      CONSTRAINT = 'spend_attempt_settled_immutable';
  END IF;
  IF OLD.ack_key IS NOT NULL AND NEW.receipt_event_key IS NULL THEN
    RAISE EXCEPTION 'Immutable dispatch acknowledgement' USING ERRCODE = '23514',
      CONSTRAINT = 'spend_attempt_ack_immutable';
  END IF;
  RETURN NEW;
END $$;
