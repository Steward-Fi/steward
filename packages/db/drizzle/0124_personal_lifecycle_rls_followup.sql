-- PGLite has no operator role-split lane. It may refresh the tiny wrappers only
-- when its current migration identity already owns them. On a split production
-- database this branch is false; the admin script is the sole replacement path.
DO $$
DECLARE
  deactivation_owner name;
  deletion_owner name;
  personal_tenant_deletion_owner name;
BEGIN
  SELECT pg_get_userbyid(p.proowner) INTO deactivation_owner
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'steward_bootstrap'
    AND p.proname = 'platform_set_user_deactivation'
    AND oidvectortypes(p.proargtypes) = 'uuid, boolean';
  SELECT pg_get_userbyid(p.proowner) INTO deletion_owner
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'steward_bootstrap'
    AND p.proname = 'platform_delete_user'
    AND oidvectortypes(p.proargtypes) = 'uuid';
  SELECT pg_get_userbyid(p.proowner) INTO personal_tenant_deletion_owner
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'steward_bootstrap'
    AND p.proname = 'platform_personal_tenant_delete'
    AND oidvectortypes(p.proargtypes) = 'text, boolean';

  IF deactivation_owner = current_user AND deletion_owner = current_user
     AND (personal_tenant_deletion_owner = current_user
          OR personal_tenant_deletion_owner IS NULL) THEN
    EXECUTE $ddl$
      CREATE OR REPLACE FUNCTION steward_bootstrap.platform_provision_user(
        p_email text,
        p_email_verified boolean,
        p_name text,
        p_custom_metadata jsonb
      )
      RETURNS TABLE (user_id uuid, is_new boolean)
      LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog
      AS 'BEGIN
  RETURN QUERY SELECT * FROM public.steward_platform_provision_user_v1(
    p_email, p_email_verified, p_name, p_custom_metadata
  );
END'
    $ddl$;
    EXECUTE $ddl$
      CREATE OR REPLACE FUNCTION steward_bootstrap.platform_user_identity(p_user_id uuid)
      RETURNS jsonb
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
      AS 'SELECT public.steward_platform_user_identity_v1(p_user_id)'
    $ddl$;
    EXECUTE $ddl$
      CREATE OR REPLACE FUNCTION steward_bootstrap.tenant_set_user_deactivation(
        p_tenant_id text,
        p_actor_id uuid,
        p_user_id uuid,
        p_deactivated boolean
      )
      RETURNS TABLE (user_id uuid, deactivated_at timestamptz, tokens_revoked_before bigint)
      LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog
      AS 'DECLARE
  actor_role text;
  target_role text;
  other_tenant_count bigint;
  other_active_owner_count bigint;
  authoritative_issued_before bigint;
BEGIN
  IF NULLIF(current_setting(''steward.tenant_id'', true), '''') IS DISTINCT FROM p_tenant_id
     OR NULLIF(current_setting(''steward.user_id'', true), '''') IS DISTINCT FROM p_actor_id::text
     OR p_tenant_id ~* ''^(default|platform|system|personal-|eth:|solana:|t-)'' THEN
    RAISE EXCEPTION ''tenant lifecycle authority denied'' USING ERRCODE = ''42501'';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(''platform_user_account_'' || p_user_id::text, 0));
  PERFORM pg_advisory_xact_lock(hashtextextended(''tenant_owner_lifecycle_'' || p_tenant_id, 0));
  SELECT membership.role INTO actor_role
  FROM public.user_tenants membership
  JOIN public.users actor ON actor.id = membership.user_id
  WHERE membership.tenant_id = p_tenant_id
    AND membership.user_id = p_actor_id
    AND actor.deactivated_at IS NULL;
  IF actor_role IS NULL OR actor_role NOT IN (''owner'', ''admin'') THEN
    RAISE EXCEPTION ''tenant admin access required'' USING ERRCODE = ''42501'';
  END IF;
  SELECT membership.role INTO target_role
  FROM public.user_tenants membership
  WHERE membership.tenant_id = p_tenant_id AND membership.user_id = p_user_id;
  IF target_role IS NULL THEN
    RAISE EXCEPTION ''user not found in tenant'' USING ERRCODE = ''P0002'';
  END IF;
  SELECT count(*) INTO other_tenant_count
  FROM public.user_tenants membership
  WHERE membership.user_id = p_user_id
    AND membership.tenant_id <> p_tenant_id
    AND membership.tenant_id <> ''personal-'' || p_user_id::text;
  IF other_tenant_count > 0 THEN
    RAISE EXCEPTION ''tenant dashboard lifecycle changes are limited to users without other tenant memberships''
      USING ERRCODE = ''23514'';
  END IF;
  IF p_deactivated AND target_role = ''owner'' THEN
    SELECT count(*) INTO other_active_owner_count
    FROM public.user_tenants membership
    JOIN public.users owner_user ON owner_user.id = membership.user_id
    WHERE membership.tenant_id = p_tenant_id
      AND membership.role = ''owner''
      AND membership.user_id <> p_user_id
      AND owner_user.deactivated_at IS NULL;
    IF other_active_owner_count < 1 THEN
      RAISE EXCEPTION ''cannot deactivate the sole owner'' USING ERRCODE = ''23514'';
    END IF;
  END IF;
  authoritative_issued_before := floor(extract(epoch FROM clock_timestamp()))::bigint + 1;
  RETURN QUERY
  UPDATE public.users target
  SET deactivated_at = CASE WHEN p_deactivated THEN now() ELSE NULL END,
      tokens_revoked_before = GREATEST(
        target.tokens_revoked_before, authoritative_issued_before
      ),
      updated_at = now()
  WHERE target.id = p_user_id
  RETURNING target.id, target.deactivated_at, target.tokens_revoked_before;
END'
    $ddl$;
    REVOKE ALL ON FUNCTION steward_bootstrap.platform_provision_user(text, boolean, text, jsonb) FROM PUBLIC;
    REVOKE ALL ON FUNCTION steward_bootstrap.platform_user_identity(uuid) FROM PUBLIC;
    REVOKE ALL ON FUNCTION steward_bootstrap.tenant_set_user_deactivation(text, uuid, uuid, boolean) FROM PUBLIC;
  END IF;
END
$$;

CREATE OR REPLACE FUNCTION public.steward_guard_personal_membership_write()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  reserved_kind text;
  is_default_guest_promotion boolean;
BEGIN
  PERFORM pg_advisory_xact_lock(
    hashtextextended('platform_user_account_' || NEW.user_id::text, 0)
  );
  PERFORM pg_advisory_xact_lock(
    hashtextextended('tenant_owner_lifecycle_' || NEW.tenant_id, 0)
  );
  is_default_guest_promotion := (
    TG_OP = 'UPDATE'
    AND lower(OLD.tenant_id) = 'default'
    AND NEW.tenant_id = OLD.tenant_id
    AND NEW.user_id = OLD.user_id
    AND NEW.user_id::text IS NOT DISTINCT FROM NULLIF(current_setting('steward.user_id', true), '')
    AND NEW.tenant_id IS NOT DISTINCT FROM NULLIF(current_setting('steward.tenant_id', true), '')
    AND current_setting('steward.verified_guest_upgrade', true) IS NOT DISTINCT FROM 'v1'
    AND OLD.role = 'guest'
    AND NEW.role = 'member'
    AND EXISTS (
      SELECT 1 FROM public.users u
      WHERE u.id = NEW.user_id AND u.is_guest = false AND u.email_verified AND u.deactivated_at IS NULL
    )
  );
  IF TG_OP = 'UPDATE'
    AND public.steward_is_reserved_tenant_id(OLD.tenant_id)
    AND NOT is_default_guest_promotion
    AND (
    NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
    OR NEW.user_id IS DISTINCT FROM OLD.user_id
    OR NEW.role IS DISTINCT FROM OLD.role
  ) THEN
    RAISE EXCEPTION 'Reserved tenant membership is immutable' USING ERRCODE = '23514';
  END IF;
  reserved_kind := public.steward_reserved_tenant_kind(NEW.tenant_id);
  IF NEW.role = 'owner' AND NOT EXISTS (
    SELECT 1 FROM public.users u
    WHERE u.id = NEW.user_id AND u.deactivated_at IS NULL
  ) THEN
    RAISE EXCEPTION 'Inactive user cannot own a tenant' USING ERRCODE = '23514';
  END IF;
  IF reserved_kind = 'fixed' AND NOT is_default_guest_promotion AND NOT COALESCE((
    lower(NEW.tenant_id) = 'default'
    AND NEW.role IN ('member', 'guest')
    AND NEW.user_id::text = NULLIF(current_setting('steward.user_id', true), '')
    AND NULLIF(current_setting('steward.lifecycle_wrapper', true), '') = 'v1'
    AND current_user = COALESCE(
      (
        SELECT pg_get_userbyid(p.proowner)
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'steward_bootstrap'
          AND p.proname = 'ensure_default_membership'
          AND oidvectortypes(p.proargtypes) = 'uuid, text'
      ),
      ''
    )
  ), false) THEN
    RAISE EXCEPTION 'Reserved tenant membership is immutable' USING ERRCODE = '23514';
  ELSIF reserved_kind = 'personal' THEN
    IF NEW.tenant_id IS DISTINCT FROM 'personal-' || NEW.user_id::text
      OR NEW.role IS DISTINCT FROM 'owner' THEN
      RAISE EXCEPTION 'Reserved tenant membership is immutable' USING ERRCODE = '23514';
    END IF;
  ELSIF reserved_kind = 'wallet' THEN
    IF NEW.role IS DISTINCT FROM 'owner'
      OR NOT public.steward_is_authoritative_wallet_tenant_owner(NEW.tenant_id, NEW.user_id) THEN
      RAISE EXCEPTION 'Reserved tenant membership is immutable' USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
