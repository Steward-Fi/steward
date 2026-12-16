-- B1: no backfill from legacy transactions. Tenant deletion cascades as in 0127-0129.
CREATE TYPE spend_attempt_phase AS ENUM ('admitted', 'prepared', 'dispatch_committed', 'cancelled');
--> statement-breakpoint
CREATE TABLE spend_attempts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id varchar(64) NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  phase spend_attempt_phase NOT NULL DEFAULT 'admitted',
  version integer NOT NULL DEFAULT 0,
  reservation_ref text,
  -- nonce_owner and charge_id are attempt-derived markers, not allocator nonces.
  nonce_owner uuid,
  signed_hash text,
  lease_owner text NOT NULL,
  lease_until timestamptz NOT NULL,
  last_actor text NOT NULL,
  dispatch_owner text,
  charge_id uuid,
  -- B1 only: T4-T6 must replace the version and last_actor = dispatch_owner
  -- pins with a relaxation that accepts existing rows without backfill.
  CONSTRAINT spend_attempt_shape CHECK (
    (phase = 'admitted' AND version = 0 OR phase = 'prepared' AND version = 1 OR
     phase IN ('dispatch_committed','cancelled') AND version = 2)
    AND (reservation_ref IS NULL) = (phase = 'cancelled')
    AND (signed_hash IS NULL) = (phase = 'admitted')
    AND (nonce_owner IS NOT NULL) = (phase IN ('prepared','dispatch_committed'))
    AND (nonce_owner IS NULL OR nonce_owner = id)
    AND (dispatch_owner IS NOT NULL) = (phase = 'dispatch_committed')
    AND (charge_id IS NOT NULL) = (phase = 'dispatch_committed')
    AND charge_id IS NOT DISTINCT FROM CASE WHEN phase = 'dispatch_committed' THEN id END
    AND (dispatch_owner IS NULL OR (dispatch_owner = lease_owner AND last_actor = dispatch_owner))
    AND btrim(last_actor) <> '' AND btrim(lease_owner) <> ''
    AND (reservation_ref IS NULL OR btrim(reservation_ref) <> '')
    AND (signed_hash IS NULL OR btrim(signed_hash) <> '')
  )
);
CREATE UNIQUE INDEX spend_attempt_reservation ON spend_attempts(tenant_id, reservation_ref);
--> statement-breakpoint
CREATE POLICY steward_tenant_isolation ON spend_attempts FOR ALL
  USING (tenant_id = steward_rls.tenant_id()) WITH CHECK (tenant_id = steward_rls.tenant_id());
ALTER TABLE spend_attempts ENABLE ROW LEVEL SECURITY;
