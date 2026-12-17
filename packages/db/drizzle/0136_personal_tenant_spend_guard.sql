-- Keep the personal platform branch in lockstep with the ordinary deletion
-- guard. Replace 0130 in place, preserving its grants and bootstrap wrapper.
-- Personal deletion fails closed until scripts/postgres/rls-bootstrap.sql
-- reruns to grant the bootstrap owner column privileges on spend_attempts.
CREATE OR REPLACE FUNCTION public.steward_platform_personal_tenant_delete_v2(
  p_tenant_id text,
  p_execute boolean DEFAULT false
)
RETURNS TABLE (
  status text,
  agent_ids text[],
  member_ids uuid[],
  active_grants_retired integer,
  terminal_grants_removed integer,
  capabilities_removed integer,
  invocation_evidence_retained integer
)
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog
AS $$
DECLARE
  owner_id uuid;
  lifecycle record;
  attempt record;
  membership_count bigint;
  owner_count bigint;
  invitation_count bigint;
  cross_tenant_capability_grant boolean := false;
BEGIN
  IF NULLIF(current_setting('steward.tenant_id', true), '') IS DISTINCT FROM 'platform' THEN
    RAISE EXCEPTION 'platform lifecycle operation requires reserved platform context';
  END IF;
  IF p_tenant_id !~ '^personal-[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' THEN
    status := 'blocked_by_personal_membership';
    RETURN NEXT;
    RETURN;
  END IF;
  owner_id := substring(p_tenant_id FROM 10)::uuid;
  SELECT * INTO lifecycle
  FROM public.steward_lock_personal_lifecycle(owner_id, p_tenant_id, true);
  IF NOT lifecycle.tenant_exists THEN
    status := 'missing';
    RETURN NEXT;
    RETURN;
  END IF;

  SELECT count(*), count(*) FILTER (
    WHERE ut.user_id = owner_id AND ut.role = 'owner'
  ) INTO membership_count, owner_count
  FROM public.user_tenants ut WHERE ut.tenant_id = p_tenant_id;
  SELECT count(*) INTO invitation_count
  FROM public.tenant_invitations ti WHERE ti.tenant_id = p_tenant_id;
  IF NOT lifecycle.user_exists OR membership_count <> 1 OR owner_count <> 1
     OR invitation_count <> 0 THEN
    status := 'blocked_by_personal_membership';
    RETURN NEXT;
    RETURN;
  END IF;
  IF EXISTS (
    SELECT 1 FROM public.upstream_credential_leases lease
    WHERE lease.tenant_id = p_tenant_id AND (
      lease.status NOT IN ('revoked', 'expired', 'failed')
      OR lease.token_hash IS NOT NULL OR lease.token_ciphertext IS NOT NULL
      OR lease.token_iv IS NOT NULL OR lease.token_auth_tag IS NOT NULL
      OR lease.token_salt IS NOT NULL
    )
  ) THEN
    status := 'blocked_by_lease';
    RETURN NEXT;
    RETURN;
  END IF;
  IF EXISTS (
    SELECT 1 FROM public.intents intent
    WHERE intent.tenant_id = p_tenant_id AND intent.intent_type = 'provider-action'
  ) OR EXISTS (
    SELECT 1 FROM public.provider_action_bindings binding
    WHERE binding.tenant_id = p_tenant_id
  ) THEN
    status := 'blocked_by_provider';
    RETURN NEXT;
    RETURN;
  END IF;

  -- The lifecycle helper in 0123 holds the tenant parent FOR UPDATE, which
  -- conflicts with both an agent insert's FK key-share and the explicit
  -- parent FOR KEY SHARE taken before the protected-create posture update.
  -- At READ COMMITTED this check sees protection if creation wins; if deletion
  -- wins, the insert or the protecting transaction cannot obtain the parent.
  -- No child row lock (or agents UPDATE privilege) is needed.
  IF EXISTS (
    SELECT 1 FROM public.agents a
    WHERE a.tenant_id = p_tenant_id AND a.is_protected
  ) THEN
    status := 'blocked_by_protected_agent';
    RETURN NEXT;
    RETURN;
  END IF;

  -- The tenant lock fences FK inserts, not phase changes. Include admitted
  -- rows in the lock set so prepare cannot win between preflight and cascade.
  -- Cancelled is terminal and holds no claims. Check on both calls.
  FOR attempt IN
    SELECT s.phase FROM public.spend_attempts s
    WHERE s.tenant_id = p_tenant_id AND s.phase <> 'cancelled'
    ORDER BY s.id FOR UPDATE
  LOOP
    IF attempt.phase <> 'admitted' THEN
      status := 'blocked_by_spend_attempt';
      RETURN NEXT;
      RETURN;
    END IF;
  END LOOP;

  SELECT COALESCE(array_agg(a.id ORDER BY a.id), ARRAY[]::text[])
  INTO agent_ids FROM public.agents a WHERE a.tenant_id = p_tenant_id;
  SELECT COALESCE(array_agg(ut.user_id ORDER BY ut.user_id), ARRAY[]::uuid[])
  INTO member_ids FROM public.user_tenants ut WHERE ut.tenant_id = p_tenant_id;
  active_grants_retired := 0;
  terminal_grants_removed := 0;
  capabilities_removed := 0;
  invocation_evidence_retained := 0;

  IF to_regclass('public.capability_grants') IS NOT NULL THEN
    EXECUTE $query$
      SELECT
        count(*) FILTER (WHERE status = 'active')::int,
        count(*) FILTER (WHERE status <> 'active')::int
      FROM public.capability_grants WHERE tenant_id = $1
    $query$ INTO active_grants_retired, terminal_grants_removed USING p_tenant_id;
    IF to_regclass('public.capabilities') IS NOT NULL THEN
      EXECUTE $query$
        SELECT EXISTS (
          SELECT 1 FROM public.capability_grants capability_grant
          JOIN public.capabilities capability
            ON capability.id = capability_grant.capability_id
          WHERE capability.tenant_id = $1
            AND capability_grant.tenant_id <> $1
        )
      $query$ INTO cross_tenant_capability_grant USING p_tenant_id;
    END IF;
  END IF;
  IF cross_tenant_capability_grant THEN
    status := 'blocked_by_capability_integrity';
    RETURN NEXT;
    RETURN;
  END IF;
  IF to_regclass('public.capabilities') IS NOT NULL THEN
    EXECUTE 'SELECT count(*)::int FROM public.capabilities WHERE tenant_id = $1'
      INTO capabilities_removed USING p_tenant_id;
  END IF;
  IF to_regclass('public.capability_invocations') IS NOT NULL THEN
    EXECUTE 'SELECT count(*)::int FROM public.capability_invocations WHERE tenant_id = $1'
      INTO invocation_evidence_retained USING p_tenant_id;
  END IF;

  IF NOT p_execute THEN
    status := 'prepared';
    RETURN NEXT;
    RETURN;
  END IF;
  IF to_regclass('public.capability_grants') IS NOT NULL THEN
    EXECUTE 'UPDATE public.capability_grants SET status = ''revoked'' WHERE tenant_id = $1 AND status = ''active'''
      USING p_tenant_id;
    EXECUTE 'DELETE FROM public.capability_grants WHERE tenant_id = $1' USING p_tenant_id;
  END IF;
  IF to_regclass('public.capabilities') IS NOT NULL THEN
    EXECUTE 'DELETE FROM public.capabilities WHERE tenant_id = $1' USING p_tenant_id;
  END IF;
  DELETE FROM public.refresh_tokens token WHERE token.tenant_id = p_tenant_id;
  DELETE FROM public.secret_routes route WHERE route.tenant_id = p_tenant_id;
  DELETE FROM public.secrets secret WHERE secret.tenant_id = p_tenant_id;
  DELETE FROM public.proxy_audit_log log WHERE log.tenant_id = p_tenant_id;
  DELETE FROM public.tenants tenant WHERE tenant.id = p_tenant_id;
  status := 'deleted';
  RETURN NEXT;
END
$$;
