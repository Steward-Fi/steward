CREATE TABLE "safe_accounts" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "tenant_id" varchar(64) NOT NULL,
  "safe_address" varchar(42) NOT NULL,
  "chain_id" integer NOT NULL,
  "version" varchar(32) NOT NULL,
  "threshold" integer NOT NULL,
  "owners" jsonb NOT NULL,
  "signer_roles" jsonb DEFAULT '[]'::jsonb NOT NULL,
  "policy_config" jsonb DEFAULT '{}'::jsonb NOT NULL,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  "updated_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "safe_accounts_tenant_id_tenants_id_fk"
    FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE CASCADE,
  CONSTRAINT "safe_accounts_threshold_chk" CHECK ("threshold" >= 1),
  CONSTRAINT "safe_accounts_chain_id_chk" CHECK ("chain_id" > 0)
);

CREATE UNIQUE INDEX "safe_accounts_tenant_chain_address_uidx"
  ON "safe_accounts" ("tenant_id", "chain_id", "safe_address");

CREATE UNIQUE INDEX "safe_accounts_tenant_id_uidx"
  ON "safe_accounts" ("tenant_id", "id");

CREATE TABLE "safe_proposals" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "tenant_id" varchar(64) NOT NULL,
  "safe_account_id" uuid NOT NULL,
  "safe_tx_hash" varchar(66) NOT NULL,
  "nonce" numeric(78, 0) NOT NULL,
  "to_address" varchar(42) NOT NULL,
  "value" numeric(78, 0) NOT NULL,
  "data" text NOT NULL,
  "operation" integer NOT NULL,
  "safe_tx_gas" numeric(78, 0) NOT NULL,
  "base_gas" numeric(78, 0) NOT NULL,
  "gas_price" numeric(78, 0) NOT NULL,
  "gas_token" varchar(42) NOT NULL,
  "refund_receiver" varchar(42) NOT NULL,
  "decoded_summary" jsonb DEFAULT '{}'::jsonb NOT NULL,
  "signatures" jsonb DEFAULT '[]'::jsonb NOT NULL,
  "required_threshold" integer NOT NULL,
  "status" varchar(16) DEFAULT 'pending' NOT NULL,
  "proposed_by" varchar(255) NOT NULL,
  "execution_tx_hash" varchar(66),
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  "updated_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "safe_proposals_tenant_id_tenants_id_fk"
    FOREIGN KEY ("tenant_id") REFERENCES "tenants"("id") ON DELETE CASCADE,
  CONSTRAINT "safe_proposals_safe_account_fk"
    FOREIGN KEY ("tenant_id", "safe_account_id")
    REFERENCES "safe_accounts"("tenant_id", "id") ON DELETE CASCADE,
  CONSTRAINT "safe_proposals_status_chk" CHECK (
    "status" IN ('pending','ready','executed','cancelled','rejected')
  ),
  CONSTRAINT "safe_proposals_operation_chk" CHECK ("operation" IN (0, 1)),
  CONSTRAINT "safe_proposals_threshold_chk" CHECK ("required_threshold" >= 1)
);

CREATE UNIQUE INDEX "safe_proposals_tenant_account_hash_uidx"
  ON "safe_proposals" ("tenant_id", "safe_account_id", "safe_tx_hash");

CREATE INDEX "safe_proposals_account_status_idx"
  ON "safe_proposals" ("safe_account_id", "status", "created_at");
--> statement-breakpoint
DROP POLICY IF EXISTS "steward_tenant_isolation" ON "safe_accounts";
CREATE POLICY "steward_tenant_isolation" ON "safe_accounts"
  FOR ALL
  USING ("tenant_id" = "steward_rls"."tenant_id"())
  WITH CHECK ("tenant_id" = "steward_rls"."tenant_id"());
--> statement-breakpoint
DROP POLICY IF EXISTS "steward_tenant_isolation" ON "safe_proposals";
CREATE POLICY "steward_tenant_isolation" ON "safe_proposals"
  FOR ALL
  USING ("tenant_id" = "steward_rls"."tenant_id"())
  WITH CHECK ("tenant_id" = "steward_rls"."tenant_id"());
--> statement-breakpoint
ALTER TABLE "safe_accounts" ENABLE ROW LEVEL SECURITY;
--> statement-breakpoint
ALTER TABLE "safe_proposals" ENABLE ROW LEVEL SECURITY;
