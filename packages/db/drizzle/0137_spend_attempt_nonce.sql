-- No production writer yet. Fail closed rather than invent an allocation for
-- any pre-existing prepared/committed fixture. MATCH SIMPLE detaches T3.
-- Legacy allocations keep a NULL owner. ALTER holds ACCESS EXCLUSIVE on
-- this small transient table through both index builds until the migration
-- transaction commits, blocking reads and writes. The existing key already
-- guarantees binding uniqueness.
ALTER TABLE evm_wallet_nonce_inflight ADD COLUMN attempt_id uuid;
CREATE UNIQUE INDEX evm_inflight_attempt ON evm_wallet_nonce_inflight
  (tenant_id, attempt_id) WHERE attempt_id IS NOT NULL;
CREATE UNIQUE INDEX evm_inflight_binding ON evm_wallet_nonce_inflight
  (tenant_id, wallet_address, chain_id, nonce, state, attempt_id);
--> statement-breakpoint
ALTER TABLE spend_attempts
  ADD COLUMN wallet_address varchar(42),
  ADD COLUMN chain_id integer,
  ADD COLUMN nonce bigint,
  ADD COLUMN binding_state varchar(16) GENERATED ALWAYS AS ('bound'::varchar) STORED,
  ADD CONSTRAINT spend_attempt_binding CHECK (
    (wallet_address IS NOT NULL) = (nonce_owner IS NOT NULL) AND
    (chain_id IS NOT NULL) = (nonce_owner IS NOT NULL) AND
    (nonce IS NOT NULL) = (nonce_owner IS NOT NULL) AND nonce >= 0
  ),
  ADD CONSTRAINT spend_attempt_inflight FOREIGN KEY
    (tenant_id, wallet_address, chain_id, nonce, binding_state, nonce_owner)
    REFERENCES evm_wallet_nonce_inflight (tenant_id, wallet_address, chain_id, nonce, state, attempt_id);
--> statement-breakpoint
CREATE UNIQUE INDEX spend_attempt_live_nonce ON spend_attempts
  (tenant_id, wallet_address, chain_id, nonce) WHERE phase <> 'cancelled';
