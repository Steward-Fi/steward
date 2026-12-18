-- Audit HMAC key rotation: record the keyring kid that signed each audit row.
-- The kid is also bound into the row's MAC preimage, so it cannot be relabelled.
-- Existing rows keep NULL, which verifies under the legacy key with the
-- original preimage. Nullable with no default and no backfill: catalog-only
-- ADD COLUMN under a brief ACCESS EXCLUSIVE lock, no table rewrite.
-- No policy, grant, or row level security setting changes.
ALTER TABLE "audit_events" ADD COLUMN IF NOT EXISTS "hmac_kid" varchar(64);
