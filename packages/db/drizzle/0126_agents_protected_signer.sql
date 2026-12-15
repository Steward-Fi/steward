-- Protected signer core.
--
-- A protected agent is an approval-gated signer whose governance posture is
-- pinned at creation: per-chain admin addresses, the eligible officer set, and
-- an M-of-N officer approval threshold. Only existing tables are altered so the
-- tenant RLS policy inventory is unchanged.
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "is_protected" boolean DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE "agents" ADD COLUMN IF NOT EXISTS "protected_config" jsonb;--> statement-breakpoint
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'agents_protected_config_shape'
      AND conrelid = 'agents'::regclass
  ) THEN
    ALTER TABLE "agents" ADD CONSTRAINT "agents_protected_config_shape" CHECK (
      ("is_protected" = false AND "protected_config" IS NULL)
      OR (
        "is_protected" = true
        AND "protected_config" IS NOT NULL
        AND jsonb_typeof("protected_config") = 'object'
      )
    );
  END IF;
END $$;--> statement-breakpoint
ALTER TABLE "approval_queue" ADD COLUMN IF NOT EXISTS "review_digest" text;--> statement-breakpoint
ALTER TABLE "approval_queue" ADD COLUMN IF NOT EXISTS "officer_approvals" jsonb DEFAULT '[]'::jsonb NOT NULL;--> statement-breakpoint
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'approval_queue_officer_approvals_array'
      AND conrelid = 'approval_queue'::regclass
  ) THEN
    ALTER TABLE "approval_queue" ADD CONSTRAINT "approval_queue_officer_approvals_array" CHECK (
      jsonb_typeof("officer_approvals") = 'array'
    );
  END IF;
END $$;
