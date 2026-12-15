ALTER TABLE transactions ADD COLUMN execution_ref varchar(128)
  CONSTRAINT transactions_execution_ref_format_chk CHECK (
    char_length(execution_ref) BETWEEN 1 AND 128 AND
    execution_ref COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9_.:@-]*$'
  );
--> statement-breakpoint
CREATE UNIQUE INDEX transactions_agent_execution_ref_uidx ON transactions (agent_id, execution_ref)
  WHERE execution_ref IS NOT NULL;
