-- Isolated Step 45.1. Existing restrictive tenant policies remain in force.
GRANT USAGE ON SCHEMA faceaccess, faceaccess_api, faceaccess_auth_internal TO faceaccess_role_admin_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_role_admin;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(), faceaccess.set_tenant_context(bigint),
    faceaccess_auth_internal.enter_activation(bigint,uuid),faceaccess_auth_internal.valid_activation_audit(text,jsonb)
    TO faceaccess_role_admin_owner;

-- Use the session authority's existing minimal eligibility projections. No credential or
-- activation receipt access is needed by the role administration owner.
CREATE FUNCTION faceaccess_auth_internal.role_admin_live(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint)
RETURNS TABLE(capabilities text[],verified_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET row_security = on AS $body$
DECLARE
    moment timestamptz := clock_timestamp();
    binding jsonb;
BEGIN
    IF p_org IS DISTINCT FROM faceaccess.current_tenant_id() OR p_exp IS NULL OR p_exp<=extract(epoch FROM moment) THEN
        RETURN;
    END IF;
    SELECT s.mfa_verified_at INTO verified_at FROM faceaccess.auth_session s
    WHERE s.organization_id=p_org AND s.session_id=p_sid AND s.user_id=p_actor
        AND s.authentication_method='PASSWORD_TOTP' AND s.revoked_at IS NULL
        AND s.mfa_verified_at<=moment AND moment<least(s.expires_at,s.idle_expires_at,s.mfa_verified_at+interval '15 minutes');
    IF NOT FOUND THEN RETURN; END IF;
    binding := faceaccess_auth_internal.admin_login_binding(p_org,p_actor);
    IF binding IS NULL THEN RETURN; END IF;
    capabilities := ARRAY(SELECT value->>0 FROM jsonb_array_elements(binding->'capabilities') ORDER BY value->>0);
    RETURN NEXT;
END;
$body$;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.role_admin_live(bigint,bigint,bigint,bigint) TO faceaccess_role_admin_owner;
GRANT CREATE ON SCHEMA faceaccess_auth_internal TO faceaccess_login_session_owner;
ALTER FUNCTION faceaccess_auth_internal.role_admin_live(bigint,bigint,bigint,bigint) OWNER TO faceaccess_login_session_owner;
REVOKE CREATE ON SCHEMA faceaccess_auth_internal FROM faceaccess_login_session_owner;

GRANT SELECT (organization_id,role_id,name,description,is_system_role),
    INSERT (organization_id,name,description), UPDATE (name,description), DELETE ON faceaccess.role TO faceaccess_role_admin_owner;
GRANT SELECT (organization_id,role_id,capability_code), INSERT (organization_id,role_id,capability_code),
    DELETE ON faceaccess.role_capability TO faceaccess_role_admin_owner;
GRANT SELECT (organization_id,user_id,role_id,is_active,deleted_at), UPDATE (role_id,updated_at)
    ON faceaccess.app_user TO faceaccess_role_admin_owner;
CREATE POLICY role_admin_read ON faceaccess.role FOR SELECT TO faceaccess_role_admin_owner USING (true);
CREATE POLICY role_admin_create ON faceaccess.role FOR INSERT TO faceaccess_role_admin_owner WITH CHECK (NOT is_system_role);
CREATE POLICY role_admin_update ON faceaccess.role FOR UPDATE TO faceaccess_role_admin_owner
    USING (NOT is_system_role) WITH CHECK (NOT is_system_role);
CREATE POLICY role_admin_delete ON faceaccess.role FOR DELETE TO faceaccess_role_admin_owner USING (NOT is_system_role);
CREATE POLICY role_admin_capability_read ON faceaccess.role_capability FOR SELECT TO faceaccess_role_admin_owner USING (true);
CREATE POLICY role_admin_capability_create ON faceaccess.role_capability FOR INSERT TO faceaccess_role_admin_owner
    WITH CHECK (EXISTS (SELECT FROM faceaccess.role r WHERE r.organization_id=role_capability.organization_id
        AND r.role_id=role_capability.role_id AND NOT r.is_system_role));
CREATE POLICY role_admin_capability_delete ON faceaccess.role_capability FOR DELETE TO faceaccess_role_admin_owner
    USING (EXISTS (SELECT FROM faceaccess.role r WHERE r.organization_id=role_capability.organization_id
        AND r.role_id=role_capability.role_id AND NOT r.is_system_role));
CREATE POLICY role_admin_user_read ON faceaccess.app_user FOR SELECT TO faceaccess_role_admin_owner USING (true);
CREATE POLICY role_admin_user_update ON faceaccess.app_user FOR UPDATE TO faceaccess_role_admin_owner
    USING (is_active AND deleted_at IS NULL AND EXISTS (SELECT FROM faceaccess.role r
        WHERE r.organization_id=app_user.organization_id AND r.role_id=app_user.role_id AND r.name<>'Administrator'))
    WITH CHECK (is_active AND deleted_at IS NULL AND EXISTS (SELECT FROM faceaccess.role r
        WHERE r.organization_id=app_user.organization_id AND r.role_id=app_user.role_id AND r.name<>'Administrator'));

-- 0010 triggers revoke PASSWORD_TOTP sessions. Scope additional access to legacy
-- PASSWORD families; only the affected user or role is passed by the mutation path.
GRANT SELECT (organization_id,session_id,user_id,authentication_method,revoked_at), UPDATE (revoked_at,revocation_reason)
    ON faceaccess.auth_session TO faceaccess_role_admin_owner;
GRANT SELECT (organization_id,session_id,revoked_at), UPDATE (revoked_at)
    ON faceaccess.auth_refresh_token TO faceaccess_role_admin_owner;
CREATE POLICY role_admin_legacy_session_read ON faceaccess.auth_session FOR SELECT TO faceaccess_role_admin_owner
    USING (authentication_method='PASSWORD');
CREATE POLICY role_admin_legacy_session_update ON faceaccess.auth_session FOR UPDATE TO faceaccess_role_admin_owner
    USING (authentication_method='PASSWORD' AND revoked_at IS NULL) WITH CHECK (authentication_method='PASSWORD' AND revoked_at IS NOT NULL);
CREATE POLICY role_admin_legacy_refresh_read ON faceaccess.auth_refresh_token FOR SELECT TO faceaccess_role_admin_owner
    USING (EXISTS (SELECT FROM faceaccess.auth_session s WHERE s.organization_id=auth_refresh_token.organization_id
        AND s.session_id=auth_refresh_token.session_id AND s.authentication_method='PASSWORD'));
CREATE POLICY role_admin_legacy_refresh_update ON faceaccess.auth_refresh_token FOR UPDATE TO faceaccess_role_admin_owner
    USING (EXISTS (SELECT FROM faceaccess.auth_session s WHERE s.organization_id=auth_refresh_token.organization_id
        AND s.session_id=auth_refresh_token.session_id AND s.authentication_method='PASSWORD'))
    WITH CHECK (revoked_at IS NOT NULL AND EXISTS (SELECT FROM faceaccess.auth_session s
        WHERE s.organization_id=auth_refresh_token.organization_id AND s.session_id=auth_refresh_token.session_id
        AND s.authentication_method='PASSWORD'));

CREATE FUNCTION faceaccess_auth_internal.role_admin_codes(p_codes jsonb)
RETURNS text[] LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $body$
DECLARE
    codes text[];
BEGIN
    IF jsonb_typeof(p_codes) IS DISTINCT FROM 'array' THEN RETURN NULL; END IF;
    IF jsonb_array_length(p_codes)>10 THEN RETURN NULL; END IF;
    IF EXISTS (SELECT FROM jsonb_array_elements(p_codes) v WHERE jsonb_typeof(v)<>'string'
        OR v#>>'{}' NOT IN ('manage_locations','manage_devices','manage_access_plans','manage_subscriptions',
            'manage_access_permissions','view_access_logs','manual_gate_control','manage_biometrics',
            'view_notification_history','receive_security_alerts')) THEN RETURN NULL; END IF;
    codes := ARRAY(SELECT DISTINCT value FROM jsonb_array_elements_text(p_codes) ORDER BY value);
    IF cardinality(codes)<>jsonb_array_length(p_codes) THEN RETURN NULL; END IF;
    RETURN codes;
END;
$body$;

CREATE FUNCTION faceaccess_auth_internal.role_admin_name_key(p_name text)
RETURNS text LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $body$
    SELECT translate(lower(p_name COLLATE "C"), U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000', '');
$body$;

CREATE FUNCTION faceaccess_auth_internal.role_admin_spec(p_spec jsonb)
RETURNS jsonb LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $body$
DECLARE
    title text := p_spec->>'name';
    details text := p_spec->>'description';
    codes text[] := faceaccess_auth_internal.role_admin_codes(p_spec->'capabilities');
BEGIN
    IF (jsonb_typeof(p_spec)='object' AND jsonb_typeof(p_spec->'name')='string'
        AND jsonb_typeof(p_spec->'description') IN ('string','null') AND codes IS NOT NULL
        AND p_spec=jsonb_build_object('name',title,'description',details,'capabilities',p_spec->'capabilities')
        AND length(title) BETWEEN 1 AND 50 AND title !~ '[[:cntrl:]]'
        AND title=btrim(title,U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000')
        AND faceaccess_auth_internal.role_admin_name_key(title) NOT IN ('','administrator','receptionist/operator','authorizeduser','visitor')
        AND (details IS NULL OR (length(details)<=255 AND details !~ '[[:cntrl:]]'))) IS NOT TRUE THEN RETURN NULL; END IF;
    RETURN jsonb_build_object('name',title,'description',details,'capabilities',to_jsonb(codes));
END;
$body$;

CREATE FUNCTION faceaccess_auth_internal.role_admin_id(p_id jsonb)
RETURNS bigint LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $body$
    SELECT CASE WHEN jsonb_typeof(p_id)='number' AND pg_input_is_valid(p_id#>>'{}','bigint')
        THEN CASE WHEN (p_id#>>'{}')::bigint>0 THEN (p_id#>>'{}')::bigint END END;
$body$;

CREATE FUNCTION faceaccess_auth_internal.role_admin_current(p_org bigint,p_role bigint)
RETURNS jsonb LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $body$
    SELECT jsonb_build_object('name',r.name,'description',r.description,'system',r.is_system_role,'capabilities',
        ARRAY(SELECT c.capability_code FROM faceaccess.role_capability c
            WHERE c.organization_id=p_org AND c.role_id=r.role_id ORDER BY c.capability_code))
    FROM faceaccess.role r WHERE r.organization_id=p_org AND r.role_id=p_role;
$body$;

CREATE FUNCTION faceaccess_auth_internal.role_admin_subordinate(p_role jsonb,p_actor_codes text[])
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $body$
    SELECT (p_role IS NOT NULL AND (p_role->>'system'='false' AND faceaccess_auth_internal.role_admin_name_key(p_role->>'name')
            NOT IN ('','administrator','receptionist/operator','authorizeduser','visitor')
        OR p_role->>'system'='true' AND p_role->>'name' IN ('Receptionist/Operator','Authorized User','Visitor'))
        AND faceaccess_auth_internal.role_admin_codes(p_role->'capabilities') <@ p_actor_codes
        AND NOT (p_actor_codes <@ faceaccess_auth_internal.role_admin_codes(p_role->'capabilities'))) IS TRUE;
$body$;

CREATE FUNCTION faceaccess_auth_internal.role_admin_revoke_legacy(p_org bigint,p_role bigint,p_user bigint)
RETURNS bigint LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $body$
    WITH revoked AS (
        UPDATE faceaccess.auth_session s SET revoked_at=clock_timestamp(),revocation_reason='identity_changed'
        WHERE s.organization_id=p_org AND s.authentication_method='PASSWORD' AND s.revoked_at IS NULL
            AND ((p_user IS NOT NULL AND s.user_id=p_user) OR (p_role IS NOT NULL AND EXISTS
                (SELECT FROM faceaccess.app_user u WHERE u.organization_id=p_org AND u.user_id=s.user_id AND u.role_id=p_role)))
        RETURNING s.session_id,s.revoked_at
    ), tokens AS (
        UPDATE faceaccess.auth_refresh_token t SET revoked_at=r.revoked_at FROM revoked r
        WHERE t.organization_id=p_org AND t.session_id=r.session_id AND t.revoked_at IS NULL
    ) SELECT count(*) FROM revoked;
$body$;

GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.role_admin_codes(jsonb),
    faceaccess_auth_internal.role_admin_name_key(text),
    faceaccess_auth_internal.role_admin_spec(jsonb),faceaccess_auth_internal.role_admin_id(jsonb),
    faceaccess_auth_internal.role_admin_current(bigint,bigint),faceaccess_auth_internal.role_admin_subordinate(jsonb,text[]),
    faceaccess_auth_internal.role_admin_revoke_legacy(bigint,bigint,bigint) TO faceaccess_role_admin_owner;

-- A USER receipt records only bounded capability sets or role IDs, never names/descriptions.
GRANT INSERT (organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,occurred_at,request_id,metadata),
    SELECT (organization_id,action,outcome,request_id) ON faceaccess.audit_log TO faceaccess_role_admin_owner;
CREATE POLICY role_admin_audit_read ON faceaccess.audit_log FOR SELECT TO faceaccess_role_admin_owner
    USING (action IN ('admin_role_created','admin_role_updated','admin_role_deleted','admin_role_assigned'));
CREATE POLICY role_admin_audit_insert ON faceaccess.audit_log FOR INSERT TO faceaccess_role_admin_owner
    WITH CHECK ((actor_type='USER' AND actor_user_id IS NOT NULL AND ip_address IS NULL AND request_id IS NOT NULL
        AND request_id<>'00000000-0000-0000-0000-000000000000'
        AND CASE action WHEN 'admin_role_assigned' THEN target_type='app_user'
            WHEN 'admin_role_created' THEN target_type='role' WHEN 'admin_role_updated' THEN target_type='role'
            WHEN 'admin_role_deleted' THEN target_type='role'
            WHEN 'admin_role_read_denied' THEN target_type IN ('role','app_user') ELSE false END
        AND CASE outcome WHEN 'DENIED' THEN target_id IS NULL AND metadata='{"reason":"not_authorized"}'::jsonb
            WHEN 'SUCCESS' THEN action<>'admin_role_read_denied' AND target_id>0 AND jsonb_typeof(metadata->'legacy_sessions_revoked')='number'
                AND metadata->>'legacy_sessions_revoked' ~ '^[0-9]+$'
                AND CASE action WHEN 'admin_role_assigned' THEN
                    faceaccess_auth_internal.role_admin_id(metadata->'previous_role') IS NOT NULL
                    AND faceaccess_auth_internal.role_admin_id(metadata->'new_role') IS NOT NULL
                    AND metadata=jsonb_build_object('previous_role',metadata->'previous_role','new_role',metadata->'new_role',
                        'legacy_sessions_revoked',metadata->'legacy_sessions_revoked')
                ELSE faceaccess_auth_internal.role_admin_codes(metadata->'previous_caps') IS NOT NULL
                    AND faceaccess_auth_internal.role_admin_codes(metadata->'new_caps') IS NOT NULL
                    AND metadata=jsonb_build_object('previous_caps',metadata->'previous_caps','new_caps',metadata->'new_caps',
                        'legacy_sessions_revoked',metadata->'legacy_sessions_revoked') END
            ELSE false END) IS TRUE);
CREATE POLICY role_admin_audit_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (action NOT IN ('admin_role_created','admin_role_updated','admin_role_deleted','admin_role_assigned','admin_role_read_denied')
        OR current_user='faceaccess_role_admin_owner');
CREATE POLICY role_admin_audit_update_guard ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (action NOT IN ('admin_role_created','admin_role_updated','admin_role_deleted','admin_role_assigned','admin_role_read_denied'))
    WITH CHECK (action NOT IN ('admin_role_created','admin_role_updated','admin_role_deleted','admin_role_assigned','admin_role_read_denied'));
CREATE POLICY role_admin_audit_delete_guard ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (action NOT IN ('admin_role_created','admin_role_updated','admin_role_deleted','admin_role_assigned','admin_role_read_denied'));
CREATE UNIQUE INDEX role_admin_success_request_idx ON faceaccess.audit_log (organization_id,request_id)
    WHERE action IN ('admin_role_created','admin_role_updated','admin_role_deleted','admin_role_assigned') AND outcome='SUCCESS';

CREATE FUNCTION faceaccess_auth_internal.role_admin_apply(p_operation text,p_org bigint,p_actor bigint,
    p_actor_codes text[],p_target bigint,p_expected jsonb,p_proposed jsonb)
RETURNS jsonb LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $body$
DECLARE
    stored_role jsonb;
    expected jsonb;
    proposed jsonb;
    previous_id bigint;
    new_id bigint;
    previous_codes text[] := ARRAY[]::text[];
    new_codes text[] := ARRAY[]::text[];
    legacy_count bigint := 0;
BEGIN
    IF p_operation='assign' THEN
        previous_id := faceaccess_auth_internal.role_admin_id(p_expected);
        new_id := faceaccess_auth_internal.role_admin_id(p_proposed);
        IF p_target IS NULL OR p_target=p_actor OR previous_id IS NULL OR new_id IS NULL OR previous_id=new_id
            OR NOT EXISTS (SELECT FROM faceaccess.app_user u WHERE u.organization_id=p_org AND u.user_id=p_target
                AND u.role_id=previous_id AND u.is_active AND u.deleted_at IS NULL)
            OR NOT faceaccess_auth_internal.role_admin_subordinate(faceaccess_auth_internal.role_admin_current(p_org,previous_id),p_actor_codes)
            OR NOT faceaccess_auth_internal.role_admin_subordinate(faceaccess_auth_internal.role_admin_current(p_org,new_id),p_actor_codes) THEN
            RETURN NULL;
        END IF;
        UPDATE faceaccess.app_user SET role_id=new_id,updated_at=clock_timestamp()
        WHERE organization_id=p_org AND user_id=p_target AND role_id=previous_id;
        IF NOT FOUND THEN RETURN NULL; END IF;
        legacy_count := faceaccess_auth_internal.role_admin_revoke_legacy(p_org,NULL,p_target);
        RETURN jsonb_build_object('target',p_target,'metadata',jsonb_build_object('previous_role',previous_id,
            'new_role',new_id,'legacy_sessions_revoked',legacy_count));
    END IF;

    IF p_operation IN ('create','update') THEN
        proposed := faceaccess_auth_internal.role_admin_spec(p_proposed);
        new_codes := faceaccess_auth_internal.role_admin_codes(proposed->'capabilities');
        IF proposed IS NULL OR NOT (new_codes <@ p_actor_codes) OR p_actor_codes <@ new_codes
            OR EXISTS (SELECT FROM faceaccess.role r WHERE r.organization_id=p_org
                AND lower(r.name)=lower(proposed->>'name') AND r.role_id IS DISTINCT FROM p_target) THEN RETURN NULL; END IF;
    END IF;
    IF p_operation='create' THEN
        IF p_target IS NOT NULL OR p_expected IS NOT NULL THEN RETURN NULL; END IF;
        INSERT INTO faceaccess.role(organization_id,name,description) VALUES(p_org,proposed->>'name',proposed->>'description')
        RETURNING role_id INTO p_target;
        INSERT INTO faceaccess.role_capability(organization_id,role_id,capability_code)
        SELECT p_org,p_target,code FROM unnest(new_codes) code;
    ELSE
        stored_role := faceaccess_auth_internal.role_admin_current(p_org,p_target);
        expected := faceaccess_auth_internal.role_admin_spec(p_expected);
        IF stored_role IS NULL OR stored_role->>'system'<>'false' OR expected IS NULL
            OR stored_role-'system' IS DISTINCT FROM expected
            OR NOT faceaccess_auth_internal.role_admin_subordinate(stored_role,p_actor_codes) THEN RETURN NULL; END IF;
        previous_codes := faceaccess_auth_internal.role_admin_codes(expected->'capabilities');
        IF p_operation='delete' THEN
            IF p_proposed IS NOT NULL OR EXISTS (SELECT FROM faceaccess.app_user WHERE organization_id=p_org AND role_id=p_target) THEN RETURN NULL; END IF;
            -- Explicit child removal keeps the narrow role-capability policy applicable.
            DELETE FROM faceaccess.role_capability WHERE organization_id=p_org AND role_id=p_target;
            DELETE FROM faceaccess.role WHERE organization_id=p_org AND role_id=p_target;
            IF NOT FOUND THEN RAISE EXCEPTION 'Role deletion failed'; END IF;
        ELSE
            IF proposed=expected THEN RETURN NULL; END IF;
            UPDATE faceaccess.role SET name=proposed->>'name',description=proposed->>'description'
            WHERE organization_id=p_org AND role_id=p_target;
            IF NOT FOUND THEN RAISE EXCEPTION 'Role update failed'; END IF;
            DELETE FROM faceaccess.role_capability WHERE organization_id=p_org AND role_id=p_target
                AND NOT (capability_code=ANY(new_codes));
            INSERT INTO faceaccess.role_capability(organization_id,role_id,capability_code)
            SELECT p_org,p_target,code FROM unnest(new_codes) code WHERE NOT (code=ANY(previous_codes));
            IF previous_codes IS DISTINCT FROM new_codes OR expected->>'name' IS DISTINCT FROM proposed->>'name' THEN
                legacy_count := faceaccess_auth_internal.role_admin_revoke_legacy(p_org,p_target,NULL);
            END IF;
        END IF;
    END IF;
    RETURN jsonb_build_object('target',p_target,'metadata',jsonb_build_object('previous_caps',previous_codes,
        'new_caps',new_codes,'legacy_sessions_revoked',legacy_count));
END;
$body$;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.role_admin_apply(text,bigint,bigint,text[],bigint,jsonb,jsonb)
    TO faceaccess_role_admin_owner;

CREATE FUNCTION faceaccess_auth_internal.role_admin_read_denied(p_org bigint,p_actor bigint,p_target_type text)
RETURNS void LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $body$
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'USER',p_actor,'admin_role_read_denied',p_target_type,'DENIED',clock_timestamp(),gen_random_uuid(),
        '{"reason":"not_authorized"}'::jsonb);
$body$;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.role_admin_read_denied(bigint,bigint,text) TO faceaccess_role_admin_owner;

-- Fixed operations accept only the gateway-validated subject/session/expiry and bounded resource inputs.
CREATE FUNCTION faceaccess_api.admin_role_list(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,p_after bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET row_security = on
SET lock_timeout = '5s' AS $body$
DECLARE actor record;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(p_org,gen_random_uuid());
    SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF NOT ('manage_roles'=ANY(actor.capabilities)) OR p_after IS NULL OR p_after<0 THEN
        PERFORM faceaccess_auth_internal.role_admin_read_denied(p_org,p_actor,'role');
        RETURN NULL;
    END IF;
    RETURN (SELECT jsonb_build_object('roles',coalesce(jsonb_agg(jsonb_build_object('role_id',page.role_id)
        || faceaccess_auth_internal.role_admin_current(p_org,page.role_id) ORDER BY page.role_id),'[]'::jsonb),
        'next_after',CASE WHEN count(*)=3 THEN max(page.role_id) END)
        FROM (SELECT role_id FROM faceaccess.role WHERE organization_id=p_org AND role_id>p_after ORDER BY role_id LIMIT 3) page);
END;
$body$;

CREATE FUNCTION faceaccess_api.admin_role_user(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,p_target bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET row_security = on
SET lock_timeout = '5s' AS $body$
DECLARE actor record; result jsonb;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(p_org,gen_random_uuid());
    SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF ARRAY['manage_roles','manage_users'] <@ actor.capabilities AND p_target<>p_actor THEN
        SELECT jsonb_build_object('user_id',u.user_id,'role_id',u.role_id) INTO result FROM faceaccess.app_user u
        WHERE u.organization_id=p_org AND u.user_id=p_target AND u.is_active AND u.deleted_at IS NULL
        AND faceaccess_auth_internal.role_admin_subordinate(faceaccess_auth_internal.role_admin_current(p_org,u.role_id),actor.capabilities);
    END IF;
    IF result IS NULL THEN PERFORM faceaccess_auth_internal.role_admin_read_denied(p_org,p_actor,'app_user'); END IF;
    RETURN result;
END;
$body$;

CREATE FUNCTION faceaccess_api.admin_role_change(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,
    p_request uuid,p_operation text,p_target bigint,p_expected jsonb,p_proposed jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET row_security = on
SET lock_timeout = '5s' AS $body$
DECLARE
    actor record;
    result jsonb;
    action_name text := CASE p_operation WHEN 'create' THEN 'admin_role_created' WHEN 'update' THEN 'admin_role_updated'
        WHEN 'delete' THEN 'admin_role_deleted' WHEN 'assign' THEN 'admin_role_assigned' END;
    target_name text := CASE p_operation WHEN 'assign' THEN 'app_user' ELSE 'role' END;
BEGIN
    IF action_name IS NULL OR p_request IS NULL OR p_request='00000000-0000-0000-0000-000000000000' THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_request);
    SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF ARRAY['manage_roles','manage_users'] <@ actor.capabilities AND clock_timestamp()<actor.verified_at+interval '5 minutes'
        AND NOT EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id=p_org AND a.request_id=p_request AND a.outcome='SUCCESS'
            AND a.action IN ('admin_role_created','admin_role_updated','admin_role_deleted','admin_role_assigned')) THEN
        result := faceaccess_auth_internal.role_admin_apply(p_operation,p_org,p_actor,actor.capabilities,p_target,p_expected,p_proposed);
    END IF;
    IF result IS NOT NULL THEN
        -- The usable original administrator and live fresh authorization must survive the locked change.
        SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
        IF NOT FOUND OR NOT (ARRAY['manage_roles','manage_users'] <@ actor.capabilities)
            OR clock_timestamp()>=actor.verified_at+interval '5 minutes' THEN RAISE EXCEPTION 'Role authorization expired'; END IF;
    END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'USER',p_actor,action_name,target_name,(result->>'target')::bigint,
        CASE WHEN result IS NULL THEN 'DENIED' ELSE 'SUCCESS' END,clock_timestamp(),p_request,
        coalesce(result->'metadata','{"reason":"not_authorized"}'::jsonb));
    RETURN CASE WHEN result IS NOT NULL THEN jsonb_build_object('target_id',result->'target') END;
END;
$body$;

GRANT EXECUTE ON FUNCTION faceaccess_api.admin_role_list(bigint,bigint,bigint,bigint,bigint),
    faceaccess_api.admin_role_user(bigint,bigint,bigint,bigint,bigint),
    faceaccess_api.admin_role_change(bigint,bigint,bigint,bigint,uuid,text,bigint,jsonb,jsonb) TO faceaccess_role_admin;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_role_admin_owner;
ALTER FUNCTION faceaccess_api.admin_role_list(bigint,bigint,bigint,bigint,bigint) OWNER TO faceaccess_role_admin_owner;
ALTER FUNCTION faceaccess_api.admin_role_user(bigint,bigint,bigint,bigint,bigint) OWNER TO faceaccess_role_admin_owner;
ALTER FUNCTION faceaccess_api.admin_role_change(bigint,bigint,bigint,bigint,uuid,text,bigint,jsonb,jsonb) OWNER TO faceaccess_role_admin_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_role_admin_owner;
