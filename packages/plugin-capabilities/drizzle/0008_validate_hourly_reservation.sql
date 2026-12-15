SET LOCAL lock_timeout = '3s';
--> statement-breakpoint
ALTER TABLE public.capability_invocations VALIDATE CONSTRAINT capability_invocations_reservation_decision_check;
