ALTER TABLE public.capability_invocations DROP CONSTRAINT capability_invocations_decision_check,
  ADD CONSTRAINT capability_invocations_reservation_decision_check CHECK (decision IN ('reserved','allow','deny','approval','error'));
