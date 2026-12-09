CREATE TABLE "application_principals" (
  "id" varchar(64) PRIMARY KEY NOT NULL,
  "tenant_id" varchar(64) NOT NULL REFERENCES "tenants"("id") ON DELETE CASCADE,
  "name" varchar(255) NOT NULL,
  "key_hash" varchar(128) NOT NULL,
  "allowed_agent_ids" jsonb DEFAULT '[]'::jsonb NOT NULL,
  "allowed_chain_ids" jsonb DEFAULT '[]'::jsonb NOT NULL,
  "status" varchar(16) DEFAULT 'active' NOT NULL,
  "created_by" varchar(255),
  "revoked_at" timestamp with time zone,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "application_principals_status_chk" CHECK ("status" IN ('active','revoked'))
);
--> statement-breakpoint
CREATE INDEX "application_principals_tenant_idx" ON "application_principals" ("tenant_id");
--> statement-breakpoint
CREATE TABLE "application_proposals" (
  "id" varchar(64) PRIMARY KEY NOT NULL,
  "tenant_id" varchar(64) NOT NULL REFERENCES "tenants"("id") ON DELETE CASCADE,
  "principal_id" varchar(64) NOT NULL REFERENCES "application_principals"("id") ON DELETE CASCADE,
  "agent_id" varchar(64) NOT NULL,
  "chain_id" integer NOT NULL,
  "to_address" varchar(64) NOT NULL,
  "value" varchar(78) DEFAULT '0' NOT NULL,
  "data" text DEFAULT '0x' NOT NULL,
  "idempotency_key" varchar(255) NOT NULL,
  "proposal_digest" varchar(80) NOT NULL,
  "status" varchar(16) DEFAULT 'pending' NOT NULL,
  "approved_by" varchar(255),
  "approved_at" timestamp with time zone,
  "executed_by" varchar(255),
  "executed_at" timestamp with time zone,
  "execution_tx_hash" varchar(128),
  "execution_error" text,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  "updated_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "application_proposals_status_chk" CHECK (
    "status" IN ('pending','approved','rejected','executing','executed','failed')
  )
);
--> statement-breakpoint
CREATE UNIQUE INDEX "application_proposals_idempotency_uidx"
  ON "application_proposals" ("tenant_id", "principal_id", "idempotency_key");
--> statement-breakpoint
CREATE INDEX "application_proposals_tenant_status_idx"
  ON "application_proposals" ("tenant_id", "status");
--> statement-breakpoint
DROP POLICY IF EXISTS "steward_tenant_isolation" ON "application_principals";
CREATE POLICY "steward_tenant_isolation" ON "application_principals"
  FOR ALL
  USING ("tenant_id" = "steward_rls"."tenant_id"())
  WITH CHECK ("tenant_id" = "steward_rls"."tenant_id"());
--> statement-breakpoint
DROP POLICY IF EXISTS "steward_tenant_isolation" ON "application_proposals";
CREATE POLICY "steward_tenant_isolation" ON "application_proposals"
  FOR ALL
  USING ("tenant_id" = "steward_rls"."tenant_id"())
  WITH CHECK ("tenant_id" = "steward_rls"."tenant_id"());
--> statement-breakpoint
ALTER TABLE "application_principals" ENABLE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE "application_proposals" ENABLE ROW LEVEL SECURITY;
