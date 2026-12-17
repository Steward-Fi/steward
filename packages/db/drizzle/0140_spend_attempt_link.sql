-- Legacy transactions are tenant-scoped through agents. No inference or
-- backfill. NO ACTION permits a tenant cascade but never erases evidence
-- merely because an individual agent or transaction is removed.
CREATE UNIQUE INDEX transactions_agent_id_id_idx ON transactions(agent_id, id);
--> statement-breakpoint
ALTER TABLE spend_attempts
  ADD COLUMN agent_id varchar(64),
  ADD COLUMN tx_id varchar(64),
  ADD CONSTRAINT spend_attempt_link_pair CHECK (
    (agent_id IS NULL) = (tx_id IS NULL) AND (tx_id IS NULL OR phase <> 'admitted')),
  ADD CONSTRAINT spend_attempt_agent FOREIGN KEY (tenant_id, agent_id) REFERENCES agents(tenant_id, id),
  ADD CONSTRAINT spend_attempt_tx FOREIGN KEY (agent_id, tx_id) REFERENCES transactions(agent_id, id);
CREATE INDEX spend_attempt_agent_links ON spend_attempts(tenant_id, agent_id) WHERE agent_id IS NOT NULL;
CREATE UNIQUE INDEX spend_attempt_tx_unique ON spend_attempts(tx_id) WHERE tx_id IS NOT NULL;
--> statement-breakpoint
-- Only T1 may attach. Even T3 keeps the link and the signed hash. Leave
-- the existing ACK and settlement freeze (including constraint names) intact.
CREATE FUNCTION steward_guard_spend_link() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.tx_id IS NULL THEN RETURN NEW; END IF;
  ELSIF OLD.tx_id IS NOT NULL THEN
    IF (NEW.tenant_id, NEW.agent_id, NEW.tx_id, NEW.signed_hash, NEW.id) IS NOT DISTINCT FROM
       (OLD.tenant_id, OLD.agent_id, OLD.tx_id, OLD.signed_hash, OLD.id) THEN RETURN NEW; END IF;
  ELSIF NEW.tx_id IS NULL OR (OLD.phase = 'admitted' AND NEW.phase = 'prepared') THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'Immutable spend transaction link' USING ERRCODE = '23514',
    CONSTRAINT = 'spend_attempt_link_immutable';
END $$;
--> statement-breakpoint
CREATE TRIGGER spend_attempt_link_guard BEFORE INSERT OR UPDATE ON spend_attempts
  FOR EACH ROW EXECUTE FUNCTION steward_guard_spend_link();
