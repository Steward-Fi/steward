-- Hierarchical delegation chains with monotonic scope attenuation and a shared
-- ancestor budget. Both tables are tenant-owned (SEC-169 direct tenant tables).
-- RLS is ENABLED here; rls-activate.sql promotes every inventoried relation to
-- FORCE during operator activation.
CREATE TABLE "delegation_grants" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "tenant_id" varchar(64) NOT NULL REFERENCES "tenants"("id") ON DELETE CASCADE,
  "parent_grant_id" uuid,
  "root_grant_id" uuid NOT NULL,
  "grantor_id" varchar(255) NOT NULL,
  "grantee_id" varchar(255) NOT NULL,
  "beneficiary_id" varchar(255) NOT NULL,
  "resource_scope" jsonb NOT NULL,
  "budget_limit_atomic" text,
  "budget_spent_atomic" text DEFAULT '0' NOT NULL,
  "budget_reserved_atomic" text DEFAULT '0' NOT NULL,
  "can_delegate" boolean DEFAULT false NOT NULL,
  "depth" integer DEFAULT 0 NOT NULL,
  "max_depth" integer DEFAULT 3 NOT NULL,
  "approval_required" boolean DEFAULT false NOT NULL,
  "approval_quorum" integer DEFAULT 0 NOT NULL,
  "status" varchar(16) DEFAULT 'active' NOT NULL,
  "reason" text,
  "expires_at" timestamp with time zone,
  "revoked_at" timestamp with time zone,
  "revoked_by" text,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  "updated_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "delegation_grants_status_chk" CHECK ("status" IN ('active','revoked','expired')),
  CONSTRAINT "delegation_grants_budget_chk" CHECK (
    ("budget_limit_atomic" IS NULL OR "budget_limit_atomic" ~ '^(0|[1-9][0-9]{0,77})$')
    AND "budget_spent_atomic" ~ '^(0|[1-9][0-9]{0,77})$'
    AND "budget_reserved_atomic" ~ '^(0|[1-9][0-9]{0,77})$'
  ),
  CONSTRAINT "delegation_grants_depth_chk" CHECK (
    "depth" >= 0 AND "max_depth" >= 0 AND "max_depth" <= 8 AND "depth" <= "max_depth"
  ),
  CONSTRAINT "delegation_grants_quorum_chk" CHECK ("approval_quorum" >= 0 AND "approval_quorum" <= 64),
  CONSTRAINT "delegation_grants_root_chk" CHECK (
    ("parent_grant_id" IS NULL AND "root_grant_id" = "id" AND "depth" = 0)
    OR ("parent_grant_id" IS NOT NULL AND "parent_grant_id" <> "id" AND "depth" > 0)
  )
);

CREATE UNIQUE INDEX "delegation_grants_tenant_id_uidx" ON "delegation_grants" ("tenant_id", "id");
CREATE INDEX "delegation_grants_parent_idx" ON "delegation_grants" ("tenant_id", "parent_grant_id");
CREATE INDEX "delegation_grants_root_idx" ON "delegation_grants" ("tenant_id", "root_grant_id");
CREATE INDEX "delegation_grants_grantee_idx" ON "delegation_grants" ("tenant_id", "grantee_id", "status");

ALTER TABLE "delegation_grants"
  ADD CONSTRAINT "delegation_grants_parent_fk"
  FOREIGN KEY ("tenant_id", "parent_grant_id")
  REFERENCES "delegation_grants"("tenant_id", "id") ON DELETE CASCADE;

CREATE TABLE "delegation_budget_reservations" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "tenant_id" varchar(64) NOT NULL REFERENCES "tenants"("id") ON DELETE CASCADE,
  "grant_id" uuid NOT NULL,
  "ancestor_grant_ids" jsonb DEFAULT '[]'::jsonb NOT NULL,
  "amount_atomic" text NOT NULL,
  "execution_ref" text NOT NULL,
  "status" varchar(16) DEFAULT 'reserved' NOT NULL,
  "expires_at" timestamp with time zone,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL,
  "updated_at" timestamp with time zone DEFAULT now() NOT NULL,
  CONSTRAINT "delegation_budget_reservations_grant_fk" FOREIGN KEY ("tenant_id", "grant_id")
    REFERENCES "delegation_grants"("tenant_id", "id") ON DELETE CASCADE,
  CONSTRAINT "delegation_budget_reservations_status_chk" CHECK ("status" IN ('reserved','settled','released')),
  CONSTRAINT "delegation_budget_reservations_amount_chk" CHECK ("amount_atomic" ~ '^[1-9][0-9]{0,77}$'),
  CONSTRAINT "delegation_budget_reservations_ref_chk" CHECK (length("execution_ref") BETWEEN 1 AND 255),
  CONSTRAINT "delegation_budget_reservations_ancestors_chk" CHECK (jsonb_typeof("ancestor_grant_ids") = 'array')
);

CREATE UNIQUE INDEX "delegation_budget_reservations_execution_ref_uidx"
  ON "delegation_budget_reservations" ("tenant_id", "execution_ref");
CREATE INDEX "delegation_budget_reservations_grant_status_idx"
  ON "delegation_budget_reservations" ("tenant_id", "grant_id", "status");
--> statement-breakpoint
DROP POLICY IF EXISTS "steward_tenant_isolation" ON "delegation_grants";
CREATE POLICY "steward_tenant_isolation" ON "delegation_grants"
  FOR ALL
  USING ("tenant_id" = "steward_rls"."tenant_id"())
  WITH CHECK ("tenant_id" = "steward_rls"."tenant_id"());
DROP POLICY IF EXISTS "steward_tenant_isolation" ON "delegation_budget_reservations";
CREATE POLICY "steward_tenant_isolation" ON "delegation_budget_reservations"
  FOR ALL
  USING ("tenant_id" = "steward_rls"."tenant_id"())
  WITH CHECK ("tenant_id" = "steward_rls"."tenant_id"());
--> statement-breakpoint
ALTER TABLE "delegation_grants" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "delegation_budget_reservations" ENABLE ROW LEVEL SECURITY;
