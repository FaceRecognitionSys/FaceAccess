-- Isolated administrator login. The existing activation APIs and RLS remain intact.
ALTER TABLE faceaccess.auth_session DROP CONSTRAINT auth_session_method,
    ADD CONSTRAINT auth_session_method CHECK (authentication_method = 'PASSWORD'
        OR (authentication_method = 'PASSWORD_TOTP' AND mfa_verified_at IS NOT NULL));

GRANT USAGE ON SCHEMA faceaccess, faceaccess_auth_internal, faceaccess_api
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_login_password, faceaccess_login_mfa, faceaccess_login_session;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(), faceaccess.set_tenant_context(bigint),
    faceaccess_auth_internal.enter_activation(bigint, uuid)
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.activation_lock_deadline(integer,timestamptz)
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner;

GRANT SELECT (organization_id,is_active,deleted_at,xmin) ON faceaccess.organization
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner;
GRANT SELECT (organization_id,user_id,role_id,is_active,deleted_at,xmin) ON faceaccess.app_user
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner;
GRANT SELECT (username) ON faceaccess.app_user TO faceaccess_login_password_owner;
GRANT SELECT (organization_id,role_id,name,is_system_role,xmin) ON faceaccess.role
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner;
GRANT SELECT (organization_id,role_id,capability_code,xmin) ON faceaccess.role_capability
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner;
GRANT SELECT (organization_id,user_id,credential_id,credential_type,revoked_at,expires_at,mfa_enrolled_at,
    mfa_last_counter,xmin) ON faceaccess.user_credential
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner;
GRANT SELECT (secret_hash,failed_attempts,locked_until), UPDATE (failed_attempts,locked_until)
    ON faceaccess.user_credential TO faceaccess_login_password_owner;
GRANT SELECT (mfa_factor_id,mfa_secret_encrypted,mfa_key_ref,failed_attempts,locked_until,last_used_at),
    UPDATE (mfa_last_counter,failed_attempts,locked_until,last_used_at)
    ON faceaccess.user_credential TO faceaccess_login_mfa_owner;
GRANT SELECT (organization_id,action,outcome,target_type,target_id,request_id,metadata)
    ON faceaccess.audit_log TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner;

CREATE POLICY admin_login_org_read ON faceaccess.organization FOR SELECT
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner USING (true);
CREATE POLICY admin_login_user_read ON faceaccess.app_user FOR SELECT
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner USING (true);
CREATE POLICY admin_login_role_read ON faceaccess.role FOR SELECT
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner USING (true);
CREATE POLICY admin_login_capability_read ON faceaccess.role_capability FOR SELECT
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner USING (true);
CREATE POLICY admin_login_credential_read ON faceaccess.user_credential FOR SELECT
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner
    USING (credential_type IN ('PASSWORD','TOTP'));
CREATE POLICY admin_login_password_attempt ON faceaccess.user_credential FOR UPDATE TO faceaccess_login_password_owner
    USING (credential_type = 'PASSWORD' AND revoked_at IS NULL)
    WITH CHECK (credential_type = 'PASSWORD' AND revoked_at IS NULL);
CREATE POLICY admin_login_factor_attempt ON faceaccess.user_credential FOR UPDATE TO faceaccess_login_mfa_owner
    USING (credential_type = 'TOTP' AND mfa_enrolled_at IS NOT NULL AND revoked_at IS NULL)
    WITH CHECK (credential_type = 'TOTP' AND mfa_enrolled_at IS NOT NULL AND revoked_at IS NULL);
CREATE POLICY admin_login_receipt_read ON faceaccess.audit_log FOR SELECT
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner
    USING (action IN ('initial_admin_activation_issued','initial_admin_activated','admin_password_proved',
        'admin_totp_claimed','admin_login_totp_denied','admin_login_succeeded'));

GRANT INSERT (organization_id,user_id,created_at,expires_at,last_seen_at,idle_expires_at,
    authentication_method,mfa_verified_at), SELECT (organization_id,session_id) ON faceaccess.auth_session TO faceaccess_login_mfa_owner;
GRANT INSERT (organization_id,session_id,token_hash,issued_at,expires_at)
    ON faceaccess.auth_refresh_token TO faceaccess_login_mfa_owner, faceaccess_login_session_owner;
GRANT SELECT (organization_id,session_id,user_id,authentication_method,mfa_verified_at,expires_at,idle_expires_at,revoked_at),
    UPDATE (last_seen_at,idle_expires_at,revoked_at,revocation_reason) ON faceaccess.auth_session TO faceaccess_login_session_owner;
GRANT SELECT (organization_id,refresh_token_id,session_id,token_hash,expires_at,consumed_at,revoked_at),
    UPDATE (consumed_at,revoked_at) ON faceaccess.auth_refresh_token TO faceaccess_login_session_owner;
CREATE POLICY admin_login_session_create ON faceaccess.auth_session FOR INSERT TO faceaccess_login_mfa_owner
    WITH CHECK (authentication_method = 'PASSWORD_TOTP' AND mfa_verified_at = created_at);
CREATE POLICY admin_login_session_return ON faceaccess.auth_session FOR SELECT TO faceaccess_login_mfa_owner
    USING (authentication_method = 'PASSWORD_TOTP');
CREATE POLICY admin_login_session_read ON faceaccess.auth_session FOR SELECT TO faceaccess_login_session_owner
    USING (authentication_method = 'PASSWORD_TOTP');
CREATE POLICY admin_login_session_update ON faceaccess.auth_session FOR UPDATE TO faceaccess_login_session_owner
    USING (authentication_method = 'PASSWORD_TOTP') WITH CHECK (authentication_method = 'PASSWORD_TOTP');
CREATE POLICY admin_login_refresh_create ON faceaccess.auth_refresh_token FOR INSERT
    TO faceaccess_login_mfa_owner, faceaccess_login_session_owner
    WITH CHECK (EXISTS (SELECT FROM faceaccess.auth_session s
        WHERE s.session_id = auth_refresh_token.session_id AND s.organization_id = auth_refresh_token.organization_id));
CREATE POLICY admin_login_refresh_read ON faceaccess.auth_refresh_token FOR SELECT TO faceaccess_login_session_owner
    USING (EXISTS (SELECT FROM faceaccess.auth_session s
        WHERE s.session_id = auth_refresh_token.session_id AND s.organization_id = auth_refresh_token.organization_id));
CREATE POLICY admin_login_refresh_update ON faceaccess.auth_refresh_token FOR UPDATE TO faceaccess_login_session_owner
    USING (true) WITH CHECK (true);

GRANT INSERT (organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    ON faceaccess.audit_log TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.valid_activation_audit(text,jsonb)
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner;
CREATE POLICY admin_login_audit_insert ON faceaccess.audit_log FOR INSERT
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner
    WITH CHECK (actor_type = 'SYSTEM' AND actor_user_id IS NULL AND target_type = 'app_user'
        AND (metadata = '{}'::jsonb OR (action = 'admin_password_proved'
            AND jsonb_typeof(metadata->'deadline') = 'number' AND metadata->>'binding' ~ '^[0-9a-f]{64}$'
            AND metadata = jsonb_build_object('deadline',metadata->'deadline','binding',metadata->>'binding')))
        AND ip_address IS NULL
        AND CASE current_user
            WHEN 'faceaccess_login_password_owner' THEN action IN ('admin_login_password_denied','admin_password_proved')
            WHEN 'faceaccess_login_mfa_owner' THEN action IN ('admin_totp_claimed','admin_login_totp_denied','admin_login_succeeded')
            WHEN 'faceaccess_login_session_owner' THEN action IN ('admin_session_refreshed','admin_session_revoked','admin_refresh_replayed')
            ELSE false END);
CREATE POLICY admin_login_audit_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (CASE action
        WHEN 'admin_login_password_denied' THEN current_user = 'faceaccess_login_password_owner'
        WHEN 'admin_password_proved' THEN current_user = 'faceaccess_login_password_owner'
        WHEN 'admin_totp_claimed' THEN current_user = 'faceaccess_login_mfa_owner'
        WHEN 'admin_login_totp_denied' THEN current_user = 'faceaccess_login_mfa_owner'
        WHEN 'admin_login_succeeded' THEN current_user = 'faceaccess_login_mfa_owner'
        WHEN 'admin_session_refreshed' THEN current_user = 'faceaccess_login_session_owner'
        WHEN 'admin_session_revoked' THEN current_user = 'faceaccess_login_session_owner'
        WHEN 'admin_refresh_replayed' THEN current_user = 'faceaccess_login_session_owner'
        ELSE true END);
CREATE POLICY admin_login_audit_update_guard ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (action NOT IN ('admin_password_proved','admin_totp_claimed','admin_login_password_denied','admin_login_totp_denied','admin_login_succeeded',
        'admin_session_refreshed','admin_session_revoked','admin_refresh_replayed'))
    WITH CHECK (action NOT IN ('admin_password_proved','admin_totp_claimed','admin_login_password_denied','admin_login_totp_denied','admin_login_succeeded',
        'admin_session_refreshed','admin_session_revoked','admin_refresh_replayed'));
CREATE POLICY admin_login_audit_delete_guard ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (action NOT IN ('admin_password_proved','admin_totp_claimed','admin_login_password_denied','admin_login_totp_denied','admin_login_succeeded',
        'admin_session_refreshed','admin_session_revoked','admin_refresh_replayed'));
CREATE UNIQUE INDEX admin_login_proof_step_idx ON faceaccess.audit_log (organization_id,request_id,action)
    WHERE action IN ('admin_password_proved','admin_totp_claimed');
CREATE UNIQUE INDEX admin_login_outcome_idx ON faceaccess.audit_log (organization_id,request_id)
    WHERE action IN ('admin_login_succeeded','admin_login_totp_denied');

CREATE FUNCTION faceaccess_auth_internal.admin_password_proof(p_org bigint,p_binding jsonb,p_attempt uuid)
RETURNS numeric LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $body$
    SELECT (a.metadata->>'deadline')::numeric FROM faceaccess.audit_log a
    WHERE a.organization_id=p_org AND a.request_id=p_attempt AND a.action='admin_password_proved'
        AND a.target_id=(p_binding->>'user')::bigint AND a.outcome='SUCCESS'
        AND a.metadata->>'binding'=encode(sha256(convert_to(p_binding::text,'UTF8')),'hex');
$body$;

CREATE FUNCTION faceaccess_auth_internal.admin_mfa_claim_live(p_org bigint,p_binding jsonb,p_attempt uuid,p_now timestamptz)
RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $body$
    SELECT faceaccess_auth_internal.admin_password_proof(p_org,p_binding,p_attempt)>extract(epoch FROM p_now)
        AND EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id=p_org AND a.request_id=p_attempt
            AND a.target_id=(p_binding->>'user')::bigint AND a.action='admin_totp_claimed')
        AND NOT EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id=p_org AND a.request_id=p_attempt
            AND a.action IN ('admin_login_succeeded','admin_login_totp_denied'));
$body$;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.admin_password_proof(bigint,jsonb,uuid),
    faceaccess_auth_internal.admin_mfa_claim_live(bigint,jsonb,uuid,timestamptz) TO faceaccess_login_mfa_owner;

-- The 0009 guard still owns enrollment and factor immutability. The login
-- finalizer may only advance an already enrolled factor's counter.
CREATE OR REPLACE FUNCTION faceaccess_auth_internal.guard_activation_credential()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $body$
BEGIN
    IF (OLD.credential_type, OLD.created_at, OLD.secret_hash, OLD.mfa_factor_id, OLD.mfa_secret_encrypted, OLD.mfa_key_ref)
        IS DISTINCT FROM
       (NEW.credential_type, NEW.created_at, NEW.secret_hash, NEW.mfa_factor_id, NEW.mfa_secret_encrypted, NEW.mfa_key_ref)
       OR OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
       OR OLD.last_used_at IS NOT NULL AND (NEW.last_used_at IS NULL OR NEW.last_used_at < OLD.last_used_at)
       OR OLD.mfa_enrolled_at IS NOT NULL AND NEW.mfa_enrolled_at IS DISTINCT FROM OLD.mfa_enrolled_at
       OR OLD.mfa_last_counter IS NOT NULL AND (NEW.mfa_last_counter IS NULL OR NEW.mfa_last_counter < OLD.mfa_last_counter)
       OR NEW.mfa_enrolled_at IS DISTINCT FROM OLD.mfa_enrolled_at
          AND (current_user <> 'faceaccess_activation_finalize_owner' OR OLD.revoked_at IS NOT NULL)
       OR NEW.mfa_last_counter IS DISTINCT FROM OLD.mfa_last_counter
          AND current_user <> 'faceaccess_activation_finalize_owner'
          AND NOT (current_user = 'faceaccess_login_mfa_owner' AND OLD.credential_type='TOTP'
              AND OLD.mfa_enrolled_at IS NOT NULL AND OLD.revoked_at IS NULL
              AND (NEW.mfa_last_counter > OLD.mfa_last_counter) IS TRUE) THEN
        RAISE EXCEPTION 'Invalid credential transition' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$body$;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.activation_envelope(bytea,text)
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner;

-- The protected activation receipts identify the original password profile and confirmed factor.
-- xmin values are transient snapshots across the KDF/custody calls, never durable identifiers.
CREATE FUNCTION faceaccess_auth_internal.admin_login_binding(p_org bigint,p_user bigint)
RETURNS jsonb LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $body$
    SELECT jsonb_build_object('org',o.organization_id,'user',u.user_id,'role',r.role_id,
        'org_rev',o.xmin::text,'user_rev',u.xmin::text,'role_rev',r.xmin::text,
        'password_id',p.credential_id,'password_rev',p.xmin::text,
        'factor_id',f.credential_id,'factor_rev',f.xmin::text,
        'profile',issued.metadata->>'password_input_profile','capabilities',(
            SELECT jsonb_agg(jsonb_build_array(rc.capability_code,rc.xmin::text) ORDER BY rc.capability_code)
            FROM faceaccess.role_capability rc WHERE rc.organization_id=p_org AND rc.role_id=r.role_id
        ))
    FROM faceaccess.organization o
    JOIN faceaccess.app_user u USING (organization_id)
    JOIN faceaccess.role r ON r.organization_id=u.organization_id AND r.role_id=u.role_id
    JOIN faceaccess.audit_log activated ON activated.organization_id=u.organization_id
        AND activated.target_type='app_user' AND activated.target_id=u.user_id
        AND activated.action='initial_admin_activated' AND activated.outcome='SUCCESS'
    JOIN faceaccess.audit_log issued ON issued.organization_id=activated.organization_id
        AND issued.request_id=activated.request_id AND issued.target_id=u.user_id
        AND issued.action='initial_admin_activation_issued' AND issued.outcome='SUCCESS'
    JOIN faceaccess.user_credential p ON p.organization_id=u.organization_id AND p.user_id=u.user_id
        AND p.credential_id=(activated.metadata->>'password_credential_id')::bigint AND p.credential_type='PASSWORD'
    JOIN faceaccess.user_credential f ON f.organization_id=u.organization_id AND f.user_id=u.user_id
        AND f.credential_id=(activated.metadata->>'factor_credential_id')::bigint AND f.credential_type='TOTP'
    WHERE o.organization_id=p_org AND u.user_id=p_user AND o.is_active AND o.deleted_at IS NULL
        AND u.is_active AND u.deleted_at IS NULL AND r.is_system_role AND r.name='Administrator'
        AND EXISTS (SELECT FROM faceaccess.role_capability rc WHERE rc.organization_id=p_org
            AND rc.role_id=r.role_id AND rc.capability_code='manage_users')
        AND p.revoked_at IS NULL AND (p.expires_at IS NULL OR p.expires_at>statement_timestamp())
        AND f.revoked_at IS NULL AND (f.expires_at IS NULL OR f.expires_at>statement_timestamp())
        AND f.mfa_enrolled_at IS NOT NULL AND f.mfa_last_counter IS NOT NULL
        AND issued.metadata->>'password_input_profile' IN ('UTF8_NFC_V1','UTF8_EXACT_V1');
$body$;

CREATE FUNCTION faceaccess_auth_internal.admin_login_audit(
    p_org bigint,p_user bigint,p_attempt uuid,p_action text,p_outcome text,p_now timestamptz
)
RETURNS void LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $body$
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id)
    VALUES(p_org,'SYSTEM',p_action,'app_user',p_user,p_outcome,p_now,p_attempt);
$body$;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.admin_login_binding(bigint,bigint),
    faceaccess_auth_internal.admin_login_audit(bigint,bigint,uuid,text,text,timestamptz)
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner;

CREATE FUNCTION faceaccess_api.admin_login_password(p_org bigint,p_username text,p_attempt uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET row_security = on
SET lock_timeout = '5s' AS $body$
DECLARE
    binding jsonb;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_attempt);
    SELECT faceaccess_auth_internal.admin_login_binding(p_org,u.user_id) INTO binding
    FROM faceaccess.app_user u WHERE u.organization_id=p_org AND u.username=lower(btrim(p_username));
    RETURN (SELECT jsonb_build_object('binding',binding,'phc',c.secret_hash,
        'deadline',extract(epoch FROM clock_timestamp()+interval '30 seconds'))
        FROM faceaccess.user_credential c WHERE c.organization_id=p_org
            AND c.credential_id=(binding->>'password_id')::bigint AND c.credential_type='PASSWORD'
            AND (c.locked_until IS NULL OR c.locked_until<=clock_timestamp()));
END;
$body$;

CREATE FUNCTION faceaccess_api.admin_login_password_passed(p_org bigint,p_binding jsonb,p_attempt uuid,p_deadline numeric)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET row_security = on
SET lock_timeout = '5s' AS $body$
DECLARE
    uid bigint := (p_binding->>'user')::bigint;
    moment timestamptz;
    pass_id bigint := (p_binding->>'password_id')::bigint;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_attempt);
    moment := clock_timestamp();
    IF (p_deadline > extract(epoch FROM moment) AND p_deadline <= extract(epoch FROM moment)+30) IS NOT TRUE
        OR p_binding IS NULL OR faceaccess_auth_internal.admin_login_binding(p_org,uid) IS DISTINCT FROM p_binding
        OR NOT EXISTS (SELECT FROM faceaccess.user_credential c
            WHERE c.organization_id=p_org AND c.credential_id=pass_id
                AND (c.locked_until IS NULL OR c.locked_until<=clock_timestamp())) THEN RETURN NULL; END IF;
    UPDATE faceaccess.user_credential SET failed_attempts=0,locked_until=NULL
    WHERE organization_id=p_org AND credential_id=pass_id AND (failed_attempts<>0 OR locked_until IS NOT NULL);
    p_binding := faceaccess_auth_internal.admin_login_binding(p_org,uid);
    INSERT INTO faceaccess.audit_log
        (organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES (p_org,'SYSTEM','admin_password_proved','app_user',uid,'SUCCESS',moment,p_attempt,
        jsonb_build_object('deadline',p_deadline,'binding',encode(sha256(convert_to(p_binding::text,'UTF8')),'hex')))
    ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RETURN NULL; END IF;
    RETURN p_binding;
END;
$body$;

CREATE FUNCTION faceaccess_api.admin_login_factor(p_org bigint,p_binding jsonb,p_attempt uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET row_security = on
SET lock_timeout = '5s' AS $body$
DECLARE
    factor jsonb;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_attempt);
    IF p_binding IS NULL OR faceaccess_auth_internal.admin_login_binding(p_org,(p_binding->>'user')::bigint)
        IS DISTINCT FROM p_binding OR (faceaccess_auth_internal.admin_password_proof(p_org,p_binding,p_attempt)
        > extract(epoch FROM clock_timestamp())) IS NOT TRUE THEN RETURN NULL; END IF;
    SELECT jsonb_build_object('factor',c.mfa_factor_id,'envelope',encode(c.mfa_secret_encrypted,'hex'),
        'key_ref',c.mfa_key_ref,'time',extract(epoch FROM clock_timestamp())) INTO factor
        FROM faceaccess.user_credential c WHERE c.organization_id=p_org
            AND c.credential_id=(p_binding->>'factor_id')::bigint AND c.credential_type='TOTP'
            AND (c.locked_until IS NULL OR c.locked_until<=clock_timestamp());
    IF factor IS NULL THEN RETURN NULL; END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id)
    VALUES(p_org,'SYSTEM','admin_totp_claimed','app_user',(p_binding->>'user')::bigint,'SUCCESS',clock_timestamp(),p_attempt)
    ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RETURN NULL; END IF;
    RETURN factor;
END;
$body$;

CREATE FUNCTION faceaccess_auth_internal.record_admin_login_failure(
    p_org bigint,p_binding jsonb,p_attempt uuid,p_kind text
)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $body$
DECLARE
    moment timestamptz;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_attempt);
    IF p_binding IS NULL OR faceaccess_auth_internal.admin_login_binding(p_org,(p_binding->>'user')::bigint)
        IS DISTINCT FROM p_binding THEN RETURN; END IF;
    moment := clock_timestamp();
    IF p_kind='TOTP' THEN
        IF faceaccess_auth_internal.admin_mfa_claim_live(p_org,p_binding,p_attempt,moment) IS NOT TRUE THEN RETURN; END IF;
    END IF;
    UPDATE faceaccess.user_credential c
    SET failed_attempts=least(c.failed_attempts,9)+1,
        locked_until=faceaccess_auth_internal.activation_lock_deadline(least(c.failed_attempts,9)+1,moment)
    WHERE c.organization_id=p_org AND c.credential_type=p_kind
        AND c.credential_id=(p_binding->>(CASE p_kind WHEN 'PASSWORD' THEN 'password_id' ELSE 'factor_id' END))::bigint
        AND (c.locked_until IS NULL OR c.locked_until<=moment);
    IF FOUND THEN
        PERFORM faceaccess_auth_internal.admin_login_audit(p_org,(p_binding->>'user')::bigint,p_attempt,
            CASE p_kind WHEN 'PASSWORD' THEN 'admin_login_password_denied' ELSE 'admin_login_totp_denied' END,'DENIED',moment);
    END IF;
END;
$body$;

CREATE FUNCTION faceaccess_api.admin_login_password_failed(p_org bigint,p_binding jsonb,p_attempt uuid)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET row_security = on
SET lock_timeout = '5s' AS $body$
    SELECT faceaccess_auth_internal.record_admin_login_failure(p_org,p_binding,p_attempt,'PASSWORD');
$body$;

CREATE FUNCTION faceaccess_api.admin_login_totp_failed(p_org bigint,p_binding jsonb,p_attempt uuid)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET row_security = on
SET lock_timeout = '5s' AS $body$
    SELECT faceaccess_auth_internal.record_admin_login_failure(p_org,p_binding,p_attempt,'TOTP');
$body$;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.record_admin_login_failure(bigint,jsonb,uuid,text)
    TO faceaccess_login_password_owner, faceaccess_login_mfa_owner;

CREATE FUNCTION faceaccess_auth_internal.admin_session_response(
    p_sid bigint,p_org bigint,p_user bigint,p_now timestamptz,p_deadline timestamptz
)
RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $body$
    SELECT jsonb_build_object('sid',p_sid,'org',p_org,'user',p_user,
        'iat',floor(extract(epoch FROM p_now))::bigint,
        'exp',floor(extract(epoch FROM least(p_deadline,p_now+interval '5 minutes')))::bigint);
$body$;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.admin_session_response(bigint,bigint,bigint,timestamptz,timestamptz)
    TO faceaccess_login_mfa_owner, faceaccess_login_session_owner;

CREATE FUNCTION faceaccess_api.finish_admin_login(p_org bigint,p_binding jsonb,p_attempt uuid,
    p_deadline numeric,p_counter bigint,p_refresh bytea)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET row_security = on
SET lock_timeout = '5s' AS $body$
DECLARE
    moment timestamptz;
    current_counter bigint;
    sid bigint;
    uid bigint := (p_binding->>'user')::bigint;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_attempt);
    moment := clock_timestamp();
    current_counter := floor(extract(epoch FROM moment)/30);
    IF (p_deadline > extract(epoch FROM moment) AND p_deadline <= extract(epoch FROM moment)+30
        AND p_counter BETWEEN current_counter-1 AND current_counter AND octet_length(p_refresh)=32
        AND faceaccess_auth_internal.admin_login_binding(p_org,uid)=p_binding
        AND faceaccess_auth_internal.admin_mfa_claim_live(p_org,p_binding,p_attempt,moment)) IS NOT TRUE THEN
        RETURN NULL;
    END IF;
    UPDATE faceaccess.user_credential
    SET mfa_last_counter=p_counter,last_used_at=moment,failed_attempts=0,locked_until=NULL
    WHERE organization_id=p_org AND credential_id=(p_binding->>'factor_id')::bigint
        AND user_id=uid AND credential_type='TOTP' AND p_counter>mfa_last_counter
        AND (locked_until IS NULL OR locked_until<=moment);
    IF NOT FOUND THEN RETURN NULL; END IF;
    INSERT INTO faceaccess.auth_session(organization_id,user_id,created_at,expires_at,last_seen_at,
        idle_expires_at,authentication_method,mfa_verified_at)
    VALUES(p_org,uid,moment,moment+interval '8 hours',moment,moment+interval '15 minutes','PASSWORD_TOTP',moment)
    RETURNING session_id INTO sid;
    INSERT INTO faceaccess.auth_refresh_token(organization_id,session_id,token_hash,issued_at,expires_at)
    VALUES(p_org,sid,p_refresh,moment,moment+interval '15 minutes');
    PERFORM faceaccess_auth_internal.admin_login_audit(p_org,uid,p_attempt,'admin_login_succeeded','SUCCESS',moment);
    RETURN faceaccess_auth_internal.admin_session_response(sid,p_org,uid,moment,moment+interval '15 minutes');
END;
$body$;

CREATE FUNCTION faceaccess_auth_internal.revoke_admin_session(
    p_org bigint,p_sid bigint,p_reason text,p_now timestamptz
)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $body$
DECLARE
    uid bigint;
BEGIN
    UPDATE faceaccess.auth_session SET revoked_at=p_now,revocation_reason=p_reason
    WHERE organization_id=p_org AND session_id=p_sid AND revoked_at IS NULL
        AND authentication_method='PASSWORD_TOTP' RETURNING user_id INTO uid;
    IF NOT FOUND THEN RETURN; END IF;
    UPDATE faceaccess.auth_refresh_token SET revoked_at=p_now
    WHERE organization_id=p_org AND session_id=p_sid AND revoked_at IS NULL;
    PERFORM faceaccess_auth_internal.admin_login_audit(p_org,uid,NULL,
        CASE WHEN p_reason='refresh_replay' THEN 'admin_refresh_replayed' ELSE 'admin_session_revoked' END,
        CASE WHEN p_reason='refresh_replay' THEN 'DENIED' ELSE 'SUCCESS' END,p_now);
END;
$body$;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.revoke_admin_session(bigint,bigint,text,timestamptz)
    TO faceaccess_login_session_owner;

CREATE FUNCTION faceaccess_api.admin_session_action(
    p_operation text,p_org bigint,p_sid bigint,p_uid bigint,p_old bytea,p_new bytea
)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET row_security = on
SET lock_timeout = '5s' AS $body$
DECLARE
    moment timestamptz;
    deadline timestamptz;
    session record;
    token record;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(p_org,gen_random_uuid());
    moment := clock_timestamp();
    IF p_operation IN ('refresh','logout') THEN
        IF octet_length(p_old) IS DISTINCT FROM 32 THEN RETURN NULL; END IF;
        SELECT t.refresh_token_id,t.session_id,t.consumed_at,t.revoked_at,t.expires_at INTO token
        FROM faceaccess.auth_refresh_token t WHERE t.organization_id=p_org AND t.token_hash=p_old;
        IF NOT FOUND THEN RETURN NULL; END IF;
        p_sid := token.session_id;
        IF p_operation='logout' THEN
            PERFORM faceaccess_auth_internal.revoke_admin_session(p_org,p_sid,'logout',moment);
            RETURN NULL;
        END IF;
        IF token.consumed_at IS NOT NULL THEN
            PERFORM faceaccess_auth_internal.revoke_admin_session(p_org,p_sid,'refresh_replay',moment);
            RETURN NULL;
        END IF;
        IF token.revoked_at IS NOT NULL OR token.expires_at<=moment
            OR octet_length(p_new) IS DISTINCT FROM 32 THEN RETURN NULL; END IF;
    ELSIF p_operation IS DISTINCT FROM 'probe' THEN
        RETURN NULL;
    END IF;
    SELECT s.user_id,s.expires_at,s.idle_expires_at,s.mfa_verified_at INTO session
    FROM faceaccess.auth_session s WHERE s.organization_id=p_org AND s.session_id=p_sid
        AND s.authentication_method='PASSWORD_TOTP' AND s.revoked_at IS NULL
        AND (p_operation='refresh' OR s.user_id=p_uid);
    IF NOT FOUND OR moment>=least(session.expires_at,session.idle_expires_at,session.mfa_verified_at+interval '15 minutes')
        OR faceaccess_auth_internal.admin_login_binding(p_org,session.user_id) IS NULL THEN RETURN NULL; END IF;
    -- The probe is read-only and authorizes only the server-selected capability.
    IF p_operation='probe' THEN
        IF NOT EXISTS (SELECT FROM faceaccess.app_user u JOIN faceaccess.role_capability rc
            USING (organization_id,role_id) WHERE u.organization_id=p_org AND u.user_id=p_uid
            AND rc.capability_code='view_audit_logs') THEN RETURN NULL; END IF;
        RETURN jsonb_build_object('allowed',true);
    END IF;
    deadline := least(session.expires_at,moment+interval '15 minutes',session.mfa_verified_at+interval '15 minutes');
    UPDATE faceaccess.auth_refresh_token SET consumed_at=moment
    WHERE organization_id=p_org AND refresh_token_id=token.refresh_token_id;
    INSERT INTO faceaccess.auth_refresh_token(organization_id,session_id,token_hash,issued_at,expires_at)
    VALUES(p_org,p_sid,p_new,moment,deadline);
    UPDATE faceaccess.auth_session SET last_seen_at=moment,idle_expires_at=deadline
    WHERE organization_id=p_org AND session_id=p_sid;
    PERFORM faceaccess_auth_internal.admin_login_audit(p_org,session.user_id,NULL,'admin_session_refreshed','SUCCESS',moment);
    RETURN faceaccess_auth_internal.admin_session_response(p_sid,p_org,session.user_id,moment,deadline);
END;
$body$;

-- Lifecycle writers must also hold the same tenant lock before changing protected rows.
-- These triggers revoke existing admin sessions even if a user or role later becomes eligible again.
CREATE FUNCTION faceaccess_auth_internal.invalidate_admin_sessions()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET row_security = on
SET lock_timeout = '5s' AS $body$
DECLARE
    org bigint := COALESCE(NEW.organization_id,OLD.organization_id);
    uid bigint;
    rid bigint;
    sid bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(org);
    PERFORM faceaccess.set_tenant_context(org);
    CASE TG_TABLE_NAME
        WHEN 'app_user' THEN uid := OLD.user_id;
        WHEN 'user_credential' THEN uid := OLD.user_id;
        WHEN 'role' THEN rid := OLD.role_id;
        WHEN 'role_capability' THEN rid := COALESCE(NEW.role_id,OLD.role_id);
        ELSE NULL;
    END CASE;
    FOR sid IN SELECT s.session_id FROM faceaccess.auth_session s JOIN faceaccess.app_user u
        ON u.organization_id=s.organization_id AND u.user_id=s.user_id
        WHERE s.organization_id=org AND s.authentication_method='PASSWORD_TOTP' AND s.revoked_at IS NULL
            AND (uid IS NULL OR s.user_id=uid) AND (rid IS NULL OR u.role_id=rid)
        ORDER BY s.session_id
    LOOP
        PERFORM faceaccess_auth_internal.revoke_admin_session(org,sid,'identity_changed',clock_timestamp());
    END LOOP;
    RETURN NULL;
END;
$body$;
CREATE TRIGGER admin_login_org_invalidate AFTER UPDATE OF is_active,deleted_at ON faceaccess.organization
    FOR EACH ROW WHEN ((OLD.is_active,OLD.deleted_at) IS DISTINCT FROM (NEW.is_active,NEW.deleted_at))
    EXECUTE FUNCTION faceaccess_auth_internal.invalidate_admin_sessions();
CREATE TRIGGER admin_login_account_invalidate AFTER UPDATE OF role_id,is_active,deleted_at ON faceaccess.app_user
    FOR EACH ROW WHEN ((OLD.role_id,OLD.is_active,OLD.deleted_at) IS DISTINCT FROM (NEW.role_id,NEW.is_active,NEW.deleted_at))
    EXECUTE FUNCTION faceaccess_auth_internal.invalidate_admin_sessions();
CREATE TRIGGER admin_login_role_invalidate AFTER UPDATE OF name,is_system_role ON faceaccess.role
    FOR EACH ROW WHEN ((OLD.name,OLD.is_system_role) IS DISTINCT FROM (NEW.name,NEW.is_system_role))
    EXECUTE FUNCTION faceaccess_auth_internal.invalidate_admin_sessions();
CREATE TRIGGER admin_login_capability_invalidate AFTER INSERT OR UPDATE OR DELETE ON faceaccess.role_capability
    FOR EACH ROW EXECUTE FUNCTION faceaccess_auth_internal.invalidate_admin_sessions();
CREATE TRIGGER admin_login_credential_invalidate AFTER UPDATE OF revoked_at,expires_at OR DELETE ON faceaccess.user_credential
    FOR EACH ROW EXECUTE FUNCTION faceaccess_auth_internal.invalidate_admin_sessions();

GRANT EXECUTE ON FUNCTION faceaccess_api.admin_login_password(bigint,text,uuid),
    faceaccess_api.admin_login_password_passed(bigint,jsonb,uuid,numeric),
    faceaccess_api.admin_login_password_failed(bigint,jsonb,uuid) TO faceaccess_login_password;
GRANT EXECUTE ON FUNCTION faceaccess_api.admin_login_factor(bigint,jsonb,uuid),
    faceaccess_api.admin_login_totp_failed(bigint,jsonb,uuid),
    faceaccess_api.finish_admin_login(bigint,jsonb,uuid,numeric,bigint,bytea) TO faceaccess_login_mfa;
GRANT EXECUTE ON FUNCTION faceaccess_api.admin_session_action(text,bigint,bigint,bigint,bytea,bytea)
    TO faceaccess_login_session;

GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner;
GRANT CREATE ON SCHEMA faceaccess_auth_internal TO faceaccess_login_session_owner;
ALTER FUNCTION faceaccess_api.admin_login_password(bigint,text,uuid) OWNER TO faceaccess_login_password_owner;
ALTER FUNCTION faceaccess_api.admin_login_password_passed(bigint,jsonb,uuid,numeric) OWNER TO faceaccess_login_password_owner;
ALTER FUNCTION faceaccess_api.admin_login_password_failed(bigint,jsonb,uuid) OWNER TO faceaccess_login_password_owner;
ALTER FUNCTION faceaccess_api.admin_login_factor(bigint,jsonb,uuid) OWNER TO faceaccess_login_mfa_owner;
ALTER FUNCTION faceaccess_api.admin_login_totp_failed(bigint,jsonb,uuid) OWNER TO faceaccess_login_mfa_owner;
ALTER FUNCTION faceaccess_api.finish_admin_login(bigint,jsonb,uuid,numeric,bigint,bytea) OWNER TO faceaccess_login_mfa_owner;
ALTER FUNCTION faceaccess_api.admin_session_action(text,bigint,bigint,bigint,bytea,bytea) OWNER TO faceaccess_login_session_owner;
ALTER FUNCTION faceaccess_auth_internal.invalidate_admin_sessions() OWNER TO faceaccess_login_session_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_login_password_owner, faceaccess_login_mfa_owner, faceaccess_login_session_owner;
REVOKE CREATE ON SCHEMA faceaccess_auth_internal FROM faceaccess_login_session_owner;
