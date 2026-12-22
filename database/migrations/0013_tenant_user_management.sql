-- Step 46.1. Preserve the restrictive tenant boundary and existing history.
GRANT USAGE ON SCHEMA faceaccess,faceaccess_api,faceaccess_auth_internal TO faceaccess_user_admin_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_user_admin;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess.set_tenant_context(bigint),
    faceaccess_auth_internal.enter_activation(bigint,uuid),
    faceaccess_auth_internal.role_admin_current(bigint,bigint),faceaccess_auth_internal.role_admin_subordinate(jsonb,text[]),
    faceaccess_auth_internal.role_admin_name_key(text),faceaccess_auth_internal.role_admin_codes(jsonb),
    faceaccess_auth_internal.role_admin_revoke_legacy(bigint,bigint,bigint),
    faceaccess_auth_internal.valid_activation_audit(text,jsonb),faceaccess_auth_internal.activation_envelope(bytea,text)
    TO faceaccess_user_admin_owner;

SET LOCAL ROLE faceaccess_login_session_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.role_admin_live(bigint,bigint,bigint,bigint) TO faceaccess_user_admin_owner;
SET LOCAL ROLE faceaccess_owner;

GRANT SELECT (organization_id,role_id,name,description,is_system_role) ON faceaccess.role TO faceaccess_user_admin_owner;
GRANT SELECT (organization_id,role_id,capability_code) ON faceaccess.role_capability TO faceaccess_user_admin_owner;
CREATE POLICY user_admin_role_read ON faceaccess.role FOR SELECT TO faceaccess_user_admin_owner USING (true);
CREATE POLICY user_admin_capability_read ON faceaccess.role_capability FOR SELECT TO faceaccess_user_admin_owner USING (true);

GRANT SELECT (organization_id,user_id,role_id,first_name,last_name,username,is_active,created_at,updated_at,deleted_at,
    email_encrypted,email_verified_at,phone_encrypted,phone_verified_at),
    INSERT (organization_id,role_id,first_name,last_name,username,updated_at),
    UPDATE (first_name,last_name,username,is_active,updated_at,deleted_at,email_encrypted,email_verified_at,phone_encrypted,phone_verified_at)
    ON faceaccess.app_user TO faceaccess_user_admin_owner;
CREATE POLICY user_admin_read ON faceaccess.app_user FOR SELECT TO faceaccess_user_admin_owner USING (true);
CREATE POLICY user_admin_insert ON faceaccess.app_user FOR INSERT TO faceaccess_user_admin_owner
    WITH CHECK (is_active AND deleted_at IS NULL AND email_encrypted IS NULL AND phone_encrypted IS NULL
        AND EXISTS (SELECT FROM faceaccess.role r WHERE r.organization_id=app_user.organization_id
            AND r.role_id=app_user.role_id AND r.name<>'Administrator'));
CREATE POLICY user_admin_update ON faceaccess.app_user FOR UPDATE TO faceaccess_user_admin_owner
    USING (deleted_at IS NULL AND EXISTS (SELECT FROM faceaccess.role r WHERE r.organization_id=app_user.organization_id
        AND r.role_id=app_user.role_id AND r.name<>'Administrator'))
    WITH CHECK ((deleted_at IS NULL OR NOT is_active) AND EXISTS (SELECT FROM faceaccess.role r
        WHERE r.organization_id=app_user.organization_id AND r.role_id=app_user.role_id AND r.name<>'Administrator'));

GRANT SELECT (organization_id,user_id,session_id,authentication_method,revoked_at), UPDATE (revoked_at,revocation_reason)
    ON faceaccess.auth_session TO faceaccess_user_admin_owner;
GRANT SELECT (organization_id,session_id,revoked_at), UPDATE (revoked_at) ON faceaccess.auth_refresh_token TO faceaccess_user_admin_owner;
CREATE POLICY user_admin_session_read ON faceaccess.auth_session FOR SELECT TO faceaccess_user_admin_owner USING (true);
CREATE POLICY user_admin_legacy_session_update ON faceaccess.auth_session FOR UPDATE TO faceaccess_user_admin_owner
    USING (authentication_method='PASSWORD' AND revoked_at IS NULL)
    WITH CHECK (authentication_method='PASSWORD' AND revoked_at IS NOT NULL);
CREATE POLICY user_admin_legacy_refresh_read ON faceaccess.auth_refresh_token FOR SELECT TO faceaccess_user_admin_owner
    USING (EXISTS (SELECT FROM faceaccess.auth_session s WHERE s.organization_id=auth_refresh_token.organization_id
        AND s.session_id=auth_refresh_token.session_id AND s.authentication_method='PASSWORD'));
CREATE POLICY user_admin_legacy_refresh_update ON faceaccess.auth_refresh_token FOR UPDATE TO faceaccess_user_admin_owner
    USING (revoked_at IS NULL AND EXISTS (SELECT FROM faceaccess.auth_session s WHERE s.organization_id=auth_refresh_token.organization_id
        AND s.session_id=auth_refresh_token.session_id AND s.authentication_method='PASSWORD'))
    WITH CHECK (revoked_at IS NOT NULL AND EXISTS (SELECT FROM faceaccess.auth_session s
        WHERE s.organization_id=auth_refresh_token.organization_id AND s.session_id=auth_refresh_token.session_id
        AND s.authentication_method='PASSWORD'));

GRANT SELECT (organization_id,user_id,credential_id,revoked_at), UPDATE (revoked_at)
    ON faceaccess.user_credential TO faceaccess_user_admin_owner;
CREATE POLICY user_admin_credential_read ON faceaccess.user_credential FOR SELECT TO faceaccess_user_admin_owner USING (true);
CREATE POLICY user_admin_credential_revoke ON faceaccess.user_credential FOR UPDATE TO faceaccess_user_admin_owner
    USING (revoked_at IS NULL) WITH CHECK (revoked_at IS NOT NULL);
GRANT SELECT (organization_id,user_id,status), UPDATE (status,updated_at)
    ON faceaccess.permission,faceaccess.user_access_plan TO faceaccess_user_admin_owner;
CREATE POLICY user_admin_permission_read ON faceaccess.permission FOR SELECT TO faceaccess_user_admin_owner USING (user_id IS NOT NULL);
CREATE POLICY user_admin_permission_invalidate ON faceaccess.permission FOR UPDATE TO faceaccess_user_admin_owner
    USING (user_id IS NOT NULL AND status<>'REVOKED') WITH CHECK (user_id IS NOT NULL AND status IN ('SUSPENDED','REVOKED'));
CREATE POLICY user_admin_term_read ON faceaccess.user_access_plan FOR SELECT TO faceaccess_user_admin_owner USING (true);
CREATE POLICY user_admin_term_invalidate ON faceaccess.user_access_plan FOR UPDATE TO faceaccess_user_admin_owner
    USING (status<>'REVOKED') WITH CHECK (status IN ('SUSPENDED','REVOKED'));

GRANT SELECT (organization_id,user_id,consent_id,withdrawn_at), UPDATE (withdrawn_at,withdrawal_reason)
    ON faceaccess.biometric_consent TO faceaccess_user_admin_owner;
GRANT SELECT (organization_id,user_id,face_data_id), DELETE ON faceaccess.face_data TO faceaccess_user_admin_owner;
CREATE POLICY user_admin_consent_read ON faceaccess.biometric_consent FOR SELECT TO faceaccess_user_admin_owner USING (true);
CREATE POLICY user_admin_consent_close ON faceaccess.biometric_consent FOR UPDATE TO faceaccess_user_admin_owner
    USING (withdrawn_at IS NULL) WITH CHECK (withdrawn_at IS NOT NULL AND withdrawal_reason='ACCOUNT_DELETED');
CREATE POLICY user_admin_template_read ON faceaccess.face_data FOR SELECT TO faceaccess_user_admin_owner USING (true);
CREATE POLICY user_admin_template_remove ON faceaccess.face_data FOR DELETE TO faceaccess_user_admin_owner
    USING (EXISTS (SELECT FROM faceaccess.app_user u WHERE u.organization_id=face_data.organization_id
        AND u.user_id=face_data.user_id AND u.deleted_at IS NOT NULL));

GRANT SELECT (organization_id,user_id,access_log_id) ON faceaccess.access_log TO faceaccess_user_admin_owner;
GRANT SELECT (organization_id,command_type,source,status,requested_by,operator_session_id,access_log_id,face_data_id,
    biometric_consent_id,password_credential_id,face_template_revision),
    UPDATE (status,completed_at,face_data_id,biometric_consent_id,face_template_revision)
    ON faceaccess.gate_command TO faceaccess_user_admin_owner;
CREATE POLICY user_admin_access_subject ON faceaccess.access_log FOR SELECT TO faceaccess_user_admin_owner USING (true);
CREATE POLICY user_admin_open_read ON faceaccess.gate_command FOR SELECT TO faceaccess_user_admin_owner USING (command_type='OPEN');
CREATE POLICY user_admin_open_cancel ON faceaccess.gate_command FOR UPDATE TO faceaccess_user_admin_owner
    USING (command_type='OPEN' AND status='PENDING') WITH CHECK (command_type='OPEN' AND status='CANCELLED');

GRANT SELECT (organization_id,user_id,channel,is_enabled,opt_out_at,consent_revision),
    UPDATE (is_enabled,opt_out_at,consent_revision,updated_at) ON faceaccess.notification_preference TO faceaccess_user_admin_owner;
GRANT SELECT (organization_id,user_id,channel,status), UPDATE (status,cancelled_at,claimed_until,claim_id,next_attempt_at)
    ON faceaccess.notification TO faceaccess_user_admin_owner;
CREATE POLICY user_admin_preference_read ON faceaccess.notification_preference FOR SELECT TO faceaccess_user_admin_owner USING (true);
CREATE POLICY user_admin_preference_disable ON faceaccess.notification_preference FOR UPDATE TO faceaccess_user_admin_owner
    USING (true) WITH CHECK (NOT is_enabled);
CREATE POLICY user_admin_notification_read ON faceaccess.notification FOR SELECT TO faceaccess_user_admin_owner USING (true);
CREATE POLICY user_admin_notification_cancel ON faceaccess.notification FOR UPDATE TO faceaccess_user_admin_owner
    USING (status IN ('PENDING','RETRY','PROCESSING')) WITH CHECK (status='CANCELLED');

-- Keep the existing MFA-family revocation authority with the Step 44 owner.
CREATE FUNCTION faceaccess_auth_internal.user_admin_revoke_mfa(p_org bigint,p_user bigint)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog,pg_temp SET row_security = on AS $body$
DECLARE sid bigint; affected bigint := 0;
BEGIN
    IF p_org IS NULL OR p_org IS DISTINCT FROM faceaccess.current_tenant_id() OR p_user IS NULL THEN
        RAISE EXCEPTION 'Missing user revocation context';
    END IF;
    FOR sid IN SELECT session_id FROM faceaccess.auth_session WHERE organization_id=p_org AND user_id=p_user
        AND authentication_method='PASSWORD_TOTP' AND revoked_at IS NULL ORDER BY session_id LOOP
        PERFORM faceaccess_auth_internal.revoke_admin_session(p_org,sid,'identity_changed',clock_timestamp());
        affected := affected+1;
    END LOOP;
    RETURN affected;
END;
$body$;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.user_admin_revoke_mfa(bigint,bigint) TO faceaccess_user_admin_owner;
GRANT CREATE ON SCHEMA faceaccess_auth_internal TO faceaccess_login_session_owner;
ALTER FUNCTION faceaccess_auth_internal.user_admin_revoke_mfa(bigint,bigint) OWNER TO faceaccess_login_session_owner;
REVOKE CREATE ON SCHEMA faceaccess_auth_internal FROM faceaccess_login_session_owner;

-- A role change invalidates only affected manual entry authorization. Account
-- lifecycle changes also match the subject through each independent proof.
CREATE FUNCTION faceaccess_auth_internal.user_admin_cancel_open(p_org bigint,p_user bigint,p_role bigint,
    p_subject boolean,p_clear_face boolean,p_now timestamptz)
RETURNS bigint LANGUAGE plpgsql SET search_path = pg_catalog,pg_temp AS $body$
DECLARE affected bigint;
BEGIN
    WITH subjects AS MATERIALIZED (
        SELECT u.user_id FROM faceaccess.app_user u WHERE u.organization_id=p_org
            AND (u.user_id=p_user OR u.role_id=p_role)
    ), faces AS MATERIALIZED (
        SELECT f.face_data_id FROM faceaccess.face_data f
        WHERE p_subject AND f.organization_id=p_org AND f.user_id=p_user
    ), consents AS MATERIALIZED (
        SELECT c.consent_id FROM faceaccess.biometric_consent c
        WHERE p_subject AND c.organization_id=p_org AND c.user_id=p_user
    )
    UPDATE faceaccess.gate_command g SET status='CANCELLED',completed_at=p_now,
        face_data_id=CASE WHEN p_clear_face AND g.face_data_id IN (SELECT face_data_id FROM faces) THEN NULL ELSE g.face_data_id END,
        biometric_consent_id=CASE WHEN p_clear_face AND g.biometric_consent_id IN (SELECT consent_id FROM consents) THEN NULL ELSE g.biometric_consent_id END,
        face_template_revision=CASE WHEN p_clear_face AND (g.face_data_id IN (SELECT face_data_id FROM faces)
            OR g.biometric_consent_id IN (SELECT consent_id FROM consents)) THEN NULL ELSE g.face_template_revision END
    WHERE g.organization_id=p_org AND g.command_type='OPEN' AND g.status='PENDING'
        AND ((g.source='MANUAL' AND (g.requested_by IN (SELECT user_id FROM subjects) OR EXISTS (
            SELECT FROM faceaccess.auth_session s WHERE s.organization_id=p_org AND s.session_id=g.operator_session_id
               AND s.user_id IN (SELECT user_id FROM subjects))))
            OR (p_subject AND (g.requested_by=p_user OR g.face_data_id IN (SELECT face_data_id FROM faces)
                OR g.biometric_consent_id IN (SELECT consent_id FROM consents)
                OR EXISTS (SELECT FROM faceaccess.auth_session s WHERE s.organization_id=p_org AND s.session_id=g.operator_session_id AND s.user_id=p_user)
                OR EXISTS (SELECT FROM faceaccess.access_log a WHERE a.organization_id=p_org AND a.access_log_id=g.access_log_id AND a.user_id=p_user)
                OR EXISTS (SELECT FROM faceaccess.user_credential c WHERE c.organization_id=p_org AND c.credential_id=g.password_credential_id AND c.user_id=p_user))));
    GET DIAGNOSTICS affected=ROW_COUNT;
    RETURN affected;
END;
$body$;

CREATE FUNCTION faceaccess_auth_internal.user_admin_role_open_invalidate()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog,pg_temp SET row_security = on
SET lock_timeout = '5s' AS $body$
DECLARE
    org bigint := coalesce(NEW.organization_id,OLD.organization_id);
    uid bigint;
    rid bigint;
BEGIN
    IF TG_TABLE_NAME='app_user' THEN uid := OLD.user_id;
    ELSE rid := coalesce(NEW.role_id,OLD.role_id); END IF;
    PERFORM pg_advisory_xact_lock(org);
    PERFORM faceaccess.set_tenant_context(org);
    PERFORM faceaccess_auth_internal.user_admin_cancel_open(org,uid,rid,false,false,clock_timestamp());
    RETURN NULL;
END;
$body$;
CREATE TRIGGER user_admin_cancel_role_assignment_open AFTER UPDATE OF role_id ON faceaccess.app_user
    FOR EACH ROW WHEN (OLD.role_id IS DISTINCT FROM NEW.role_id)
    EXECUTE FUNCTION faceaccess_auth_internal.user_admin_role_open_invalidate();
CREATE TRIGGER user_admin_cancel_role_capability_open AFTER INSERT OR UPDATE OR DELETE ON faceaccess.role_capability
    FOR EACH ROW EXECUTE FUNCTION faceaccess_auth_internal.user_admin_role_open_invalidate();
CREATE TRIGGER user_admin_cancel_role_definition_open AFTER UPDATE OF name,is_system_role ON faceaccess.role
    FOR EACH ROW WHEN ((OLD.name,OLD.is_system_role) IS DISTINCT FROM (NEW.name,NEW.is_system_role))
    EXECUTE FUNCTION faceaccess_auth_internal.user_admin_role_open_invalidate();

CREATE FUNCTION faceaccess_auth_internal.user_admin_cancel_notifications(p_org bigint,p_user bigint,p_channel text,
    p_disable boolean,p_now timestamptz)
RETURNS jsonb LANGUAGE plpgsql SET search_path = pg_catalog,pg_temp AS $body$
DECLARE preferences bigint := 0; jobs bigint;
BEGIN
    IF p_disable THEN
        UPDATE faceaccess.notification_preference SET is_enabled=false,consent_revision=consent_revision+1,
            opt_out_at=CASE WHEN is_enabled THEN p_now ELSE opt_out_at END,updated_at=p_now
        WHERE organization_id=p_org AND user_id=p_user AND (p_channel IS NULL OR channel=p_channel);
        GET DIAGNOSTICS preferences=ROW_COUNT;
    END IF;
    UPDATE faceaccess.notification SET status='CANCELLED',cancelled_at=p_now,claim_id=NULL,claimed_until=NULL,next_attempt_at=NULL
    WHERE organization_id=p_org AND user_id=p_user AND (p_channel IS NULL OR channel=p_channel)
        AND status IN ('PENDING','RETRY','PROCESSING');
    GET DIAGNOSTICS jobs=ROW_COUNT;
    RETURN jsonb_build_object('preferences',preferences,'notifications',jobs);
END;
$body$;

CREATE FUNCTION faceaccess_auth_internal.user_admin_lifecycle_effects(p_org bigint,p_user bigint,p_delete boolean,p_now timestamptz)
RETURNS jsonb LANGUAGE plpgsql SET search_path = pg_catalog,pg_temp AS $body$
DECLARE
    disposition text := CASE WHEN p_delete THEN 'REVOKED' ELSE 'SUSPENDED' END;
    permissions bigint;
    terms bigint;
    opens bigint;
    revoked_credentials bigint := 0;
    closed_consents bigint := 0;
    removed_templates bigint := 0;
BEGIN
    UPDATE faceaccess.permission SET status=disposition,updated_at=p_now WHERE organization_id=p_org AND user_id=p_user
        AND (status='ACTIVE' OR p_delete AND status='SUSPENDED');
    GET DIAGNOSTICS permissions=ROW_COUNT;
    UPDATE faceaccess.user_access_plan SET status=disposition,updated_at=p_now WHERE organization_id=p_org AND user_id=p_user
        AND (status='ACTIVE' OR p_delete AND status='SUSPENDED');
    GET DIAGNOSTICS terms=ROW_COUNT;
    opens := faceaccess_auth_internal.user_admin_cancel_open(p_org,p_user,NULL,true,p_delete,p_now);
    IF p_delete THEN
        UPDATE faceaccess.user_credential SET revoked_at=p_now WHERE organization_id=p_org AND user_id=p_user AND revoked_at IS NULL;
        GET DIAGNOSTICS revoked_credentials=ROW_COUNT;
        UPDATE faceaccess.biometric_consent SET withdrawn_at=p_now,withdrawal_reason='ACCOUNT_DELETED'
        WHERE organization_id=p_org AND user_id=p_user AND withdrawn_at IS NULL;
        GET DIAGNOSTICS closed_consents=ROW_COUNT;
        DELETE FROM faceaccess.face_data WHERE organization_id=p_org AND user_id=p_user;
        GET DIAGNOSTICS removed_templates=ROW_COUNT;
    END IF;
    RETURN jsonb_build_object('permissions',permissions,'terms',terms,'opens',opens,'credentials',revoked_credentials,
        'consents',closed_consents,'templates',removed_templates)
        || faceaccess_auth_internal.user_admin_cancel_notifications(p_org,p_user,NULL,p_delete,p_now);
END;
$body$;

CREATE FUNCTION faceaccess_auth_internal.user_admin_audit_shape(p_action text,p_outcome text,p_target bigint,p_metadata jsonb)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog,pg_temp AS $body$
BEGIN
    IF p_action NOT IN ('admin_user_create','admin_user_profile','admin_user_suspend','admin_user_reactivate',
        'admin_user_soft_delete','admin_user_contact_write','admin_user_contact_read','admin_user_read_denied') THEN RETURN false; END IF;
    IF p_outcome='DENIED' THEN
        RETURN p_target IS NULL AND p_metadata='{"reason":"not_authorized"}'::jsonb;
    END IF;
    IF (p_outcome='SUCCESS' AND p_action<>'admin_user_read_denied' AND p_target>0
        AND jsonb_typeof(p_metadata->'fields')='array' AND jsonb_typeof(p_metadata->'counts')='object'
        AND jsonb_typeof(p_metadata->'role_id')='number' AND p_metadata->>'role_id' ~ '^[1-9][0-9]{0,18}$'
        AND jsonb_typeof(p_metadata->'previous_active') IN ('null','boolean') AND jsonb_typeof(p_metadata->'active')='boolean'
        AND p_metadata=jsonb_build_object('fields',p_metadata->'fields','role_id',p_metadata->'role_id',
            'previous_active',p_metadata->'previous_active','active',p_metadata->'active','counts',p_metadata->'counts')) IS NOT TRUE THEN
        RETURN false;
    END IF;
    RETURN jsonb_array_length(p_metadata->'fields') BETWEEN 1 AND 6
        AND NOT EXISTS (SELECT FROM jsonb_array_elements(p_metadata->'fields') v WHERE jsonb_typeof(v)<>'string'
            OR v#>>'{}' NOT IN ('first_name','last_name','username','is_active','deleted_at','email','whatsapp'))
        AND NOT EXISTS (SELECT FROM jsonb_each(p_metadata->'counts') v WHERE v.key NOT IN
            ('sessions','permissions','terms','opens','credentials','consents','templates','preferences','notifications')
            OR jsonb_typeof(v.value)<>'number' OR v.value#>>'{}' !~ '^[0-9]{1,19}$');
END;
$body$;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.user_admin_audit_shape(text,text,bigint,jsonb) TO faceaccess_user_admin_owner;
GRANT SELECT (organization_id,action,target_type,target_id,outcome,occurred_at,request_id,metadata),
    INSERT (organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    ON faceaccess.audit_log TO faceaccess_user_admin_owner;
CREATE POLICY user_admin_audit_read ON faceaccess.audit_log FOR SELECT TO faceaccess_user_admin_owner
    USING (starts_with(action,'admin_user_') OR action IN ('organization_provisioned','initial_admin_enrollment_authorized',
        'initial_admin_password_enrolled','initial_admin_activation_issued','initial_admin_activation_held','initial_admin_activated'));
CREATE POLICY user_admin_audit_insert ON faceaccess.audit_log FOR INSERT TO faceaccess_user_admin_owner
    WITH CHECK ((actor_type='USER' AND actor_user_id IS NOT NULL AND ip_address IS NULL AND target_type='app_user'
        AND request_id<>'00000000-0000-0000-0000-000000000000'
        AND faceaccess_auth_internal.user_admin_audit_shape(action,outcome,target_id,metadata)) IS TRUE);
CREATE POLICY user_admin_audit_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (NOT starts_with(action,'admin_user_') OR current_user='faceaccess_user_admin_owner');
CREATE POLICY user_admin_audit_update_guard ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (NOT starts_with(action,'admin_user_')) WITH CHECK (NOT starts_with(action,'admin_user_'));
CREATE POLICY user_admin_audit_delete_guard ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (NOT starts_with(action,'admin_user_'));
CREATE UNIQUE INDEX user_admin_success_request_idx ON faceaccess.audit_log (organization_id,request_id)
    WHERE starts_with(action,'admin_user_') AND outcome='SUCCESS';

CREATE FUNCTION faceaccess_auth_internal.user_admin_audit(p_org bigint,p_actor bigint,p_request uuid,p_action text,
    p_target bigint,p_metadata jsonb)
RETURNS void LANGUAGE sql SET search_path = pg_catalog,pg_temp AS $body$
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'USER',p_actor,p_action,'app_user',p_target,CASE WHEN p_target IS NULL THEN 'DENIED' ELSE 'SUCCESS' END,
        clock_timestamp(),p_request,coalesce(p_metadata,'{"reason":"not_authorized"}'::jsonb));
$body$;

CREATE FUNCTION faceaccess_auth_internal.user_admin_protected(p_org bigint,p_user bigint,p_created timestamptz)
RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog,pg_temp AS $body$
    SELECT EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id=p_org AND a.outcome='SUCCESS' AND (
        (a.target_type='app_user' AND a.target_id=p_user AND a.action IN ('initial_admin_enrollment_authorized',
            'initial_admin_password_enrolled','initial_admin_activation_issued','initial_admin_activation_held','initial_admin_activated'))
        OR (a.action='organization_provisioned' AND a.target_type='organization' AND a.target_id=p_org AND
            (a.metadata->'administrator_user_id'=to_jsonb(p_user)
                OR NOT (a.metadata ? 'administrator_user_id') AND a.occurred_at=p_created))));
$body$;

CREATE FUNCTION faceaccess_auth_internal.user_admin_profile_view(p_org bigint,p_user bigint)
RETURNS jsonb LANGUAGE sql STABLE SET search_path = pg_catalog,pg_temp AS $body$
    SELECT jsonb_build_object('user_id',u.user_id,'role_id',u.role_id,'first_name',u.first_name,'last_name',u.last_name,
        'username',u.username,'is_active',u.is_active,'updated_at',u.updated_at,'email_present',u.email_encrypted IS NOT NULL,
        'email_verified',u.email_verified_at IS NOT NULL,'phone_present',u.phone_encrypted IS NOT NULL,'phone_verified',u.phone_verified_at IS NOT NULL)
    FROM faceaccess.app_user u WHERE u.organization_id=p_org AND u.user_id=p_user AND u.deleted_at IS NULL;
$body$;

-- Validate framing only. The later trusted backend owns AEAD verification and keys.
CREATE FUNCTION faceaccess_auth_internal.user_admin_contact_envelope(p_value bytea)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog AS $body$
DECLARE total integer := octet_length(p_value); key_bytes integer;
BEGIN
    IF p_value IS NULL THEN RETURN true; END IF;
    IF total NOT BETWEEN 32 AND 1024 THEN RETURN false; END IF;
    IF get_byte(p_value,0)<>1 THEN RETURN false; END IF;
    key_bytes := get_byte(p_value,1);
    RETURN key_bytes BETWEEN 1 AND 64 AND total>=31+key_bytes
        AND encode(substring(p_value FROM 3 FOR key_bytes),'escape') ~ '^[A-Za-z0-9._-]+$';
END;
$body$;

-- The lower-level operations run exclusively under the named API owner.
CREATE FUNCTION faceaccess_auth_internal.user_admin_write(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,
    p_request uuid,p_op text,p_user bigint,p_expected timestamptz,p_active boolean,p_role bigint,
    p_first text,p_last text,p_username text,p_channel text,p_envelope bytea)
RETURNS jsonb LANGUAGE plpgsql SET search_path = pg_catalog,pg_temp AS $body$
DECLARE
    actor record;
    target record;
    action_name text := 'admin_user_'||lower(p_op);
    now_at timestamptz;
    revised timestamptz;
    first_name_value text := btrim(p_first);
    last_name_value text := btrim(p_last);
    username_value text := lower(btrim(p_username));
    fields text[];
    counts jsonb := '{}'::jsonb;
    result jsonb;
    prior_active boolean;
    new_active boolean;
    role_id_value bigint;
    invalidate boolean := false;
    affected bigint;
BEGIN
    IF p_request IS NULL OR p_request='00000000-0000-0000-0000-000000000000'
        OR (p_op IN ('CREATE','PROFILE','SUSPEND','REACTIVATE','SOFT_DELETE','CONTACT_WRITE')) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_request);
    SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
    IF NOT FOUND THEN RETURN NULL; END IF;

    <<operation>> BEGIN
        IF NOT ('manage_users'=ANY(actor.capabilities)) OR clock_timestamp()>=actor.verified_at+interval '5 minutes'
            OR EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id=p_org AND a.request_id=p_request
                AND starts_with(a.action,'admin_user_') AND a.outcome='SUCCESS') THEN EXIT operation; END IF;
        IF p_op IN ('CREATE','PROFILE') AND ((length(first_name_value) BETWEEN 1 AND 100 AND first_name_value !~ '[[:cntrl:]]'
            AND first_name_value ~ '[^[:space:]]' AND length(last_name_value) BETWEEN 1 AND 100 AND last_name_value !~ '[[:cntrl:]]'
            AND last_name_value ~ '[^[:space:]]' AND length(username_value) BETWEEN 1 AND 100 AND username_value !~ '[[:cntrl:]]'
            AND username_value ~ '[^[:space:]]') IS NOT TRUE OR EXISTS (SELECT FROM faceaccess.app_user u
            WHERE u.organization_id=p_org AND u.username=username_value AND u.user_id IS DISTINCT FROM p_user)) THEN EXIT operation; END IF;

        IF p_op='CREATE' THEN
            IF NOT ('manage_roles'=ANY(actor.capabilities)) OR NOT faceaccess_auth_internal.role_admin_subordinate(
                faceaccess_auth_internal.role_admin_current(p_org,p_role),actor.capabilities) THEN EXIT operation; END IF;
            INSERT INTO faceaccess.app_user(organization_id,role_id,first_name,last_name,username,updated_at)
            VALUES(p_org,p_role,first_name_value,last_name_value,username_value,clock_timestamp())
            ON CONFLICT (organization_id,username) DO NOTHING RETURNING user_id INTO p_user;
            IF NOT FOUND THEN EXIT operation; END IF;
            fields := ARRAY['first_name','last_name','username'];
            role_id_value := p_role;
            new_active := true;
        ELSE
            SELECT u.role_id,u.created_at,u.updated_at,u.first_name,u.last_name,u.username,u.is_active,
                u.email_encrypted,u.phone_encrypted INTO target FROM faceaccess.app_user u
            WHERE u.organization_id=p_org AND u.user_id=p_user AND u.user_id<>p_actor AND u.deleted_at IS NULL
            FOR UPDATE;
            IF NOT FOUND OR p_expected IS NULL OR target.updated_at IS DISTINCT FROM p_expected
                OR NOT faceaccess_auth_internal.role_admin_subordinate(faceaccess_auth_internal.role_admin_current(p_org,target.role_id),actor.capabilities)
                OR faceaccess_auth_internal.user_admin_protected(p_org,p_user,target.created_at) THEN EXIT operation; END IF;
            now_at := clock_timestamp();
            revised := greatest(now_at,target.updated_at+interval '1 microsecond');
            role_id_value := target.role_id;
            prior_active := target.is_active;
            new_active := prior_active;
            IF p_op='PROFILE' THEN
                fields := array_remove(ARRAY[
                    CASE WHEN target.first_name IS DISTINCT FROM first_name_value THEN 'first_name' END,
                    CASE WHEN target.last_name IS DISTINCT FROM last_name_value THEN 'last_name' END,
                    CASE WHEN target.username IS DISTINCT FROM username_value THEN 'username' END],NULL);
                IF cardinality(fields)=0 THEN EXIT operation; END IF;
                invalidate := 'username'=ANY(fields);
                UPDATE faceaccess.app_user SET first_name=first_name_value,last_name=last_name_value,username=username_value,updated_at=revised
                WHERE organization_id=p_org AND user_id=p_user;
                IF NOT FOUND THEN RAISE EXCEPTION 'User profile update failed'; END IF;
            ELSIF p_op='CONTACT_WRITE' THEN
                IF (p_channel IN ('EMAIL','WHATSAPP')) IS NOT TRUE OR NOT faceaccess_auth_internal.user_admin_contact_envelope(p_envelope)
                    OR (CASE p_channel WHEN 'EMAIL' THEN target.email_encrypted ELSE target.phone_encrypted END)
                        IS NOT DISTINCT FROM p_envelope THEN EXIT operation; END IF;
                fields := ARRAY[lower(p_channel)];
                invalidate := true;
                IF p_channel='EMAIL' THEN
                    UPDATE faceaccess.app_user SET email_encrypted=p_envelope,email_verified_at=NULL,updated_at=revised
                    WHERE organization_id=p_org AND user_id=p_user;
                ELSE
                    UPDATE faceaccess.app_user SET phone_encrypted=p_envelope,phone_verified_at=NULL,updated_at=revised
                    WHERE organization_id=p_org AND user_id=p_user;
                END IF;
                IF NOT FOUND THEN RAISE EXCEPTION 'User contact update failed'; END IF;
                counts := faceaccess_auth_internal.user_admin_cancel_notifications(p_org,p_user,p_channel,true,now_at);
            ELSE
                IF p_active IS NULL OR target.is_active IS DISTINCT FROM p_active
                    OR p_op='SUSPEND' AND NOT p_active OR p_op='REACTIVATE' AND p_active THEN EXIT operation; END IF;
                new_active := p_op='REACTIVATE';
                fields := CASE WHEN p_op='SOFT_DELETE' THEN ARRAY['is_active','deleted_at','email','whatsapp'] ELSE ARRAY['is_active'] END;
                IF NOT new_active THEN
                    affected := faceaccess_auth_internal.user_admin_revoke_mfa(p_org,p_user)
                        +faceaccess_auth_internal.role_admin_revoke_legacy(p_org,NULL,p_user);
                    counts := jsonb_build_object('sessions',affected);
                END IF;
                IF p_op='SOFT_DELETE' THEN
                    UPDATE faceaccess.app_user SET is_active=false,deleted_at=now_at,updated_at=revised,
                        email_encrypted=NULL,email_verified_at=NULL,phone_encrypted=NULL,phone_verified_at=NULL
                    WHERE organization_id=p_org AND user_id=p_user;
                ELSE
                    UPDATE faceaccess.app_user SET is_active=new_active,updated_at=revised WHERE organization_id=p_org AND user_id=p_user;
                END IF;
                IF NOT FOUND THEN RAISE EXCEPTION 'User lifecycle update failed'; END IF;
                IF NOT new_active THEN
                    counts := counts||faceaccess_auth_internal.user_admin_lifecycle_effects(p_org,p_user,p_op='SOFT_DELETE',now_at);
                END IF;
            END IF;
            IF invalidate THEN
                affected := faceaccess_auth_internal.user_admin_revoke_mfa(p_org,p_user)
                    +faceaccess_auth_internal.role_admin_revoke_legacy(p_org,NULL,p_user);
                counts := counts||jsonb_build_object('sessions',affected,'opens',
                    faceaccess_auth_internal.user_admin_cancel_open(p_org,p_user,NULL,true,false,now_at));
            END IF;
        END IF;

        SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
        IF NOT FOUND OR NOT ('manage_users'=ANY(actor.capabilities)) OR clock_timestamp()>=actor.verified_at+interval '5 minutes'
            OR p_op='CREATE' AND NOT ('manage_roles'=ANY(actor.capabilities)) THEN RAISE EXCEPTION 'User authorization expired'; END IF;
        result := CASE WHEN p_op='SOFT_DELETE' THEN jsonb_build_object('user_id',p_user,'deleted',true,'updated_at',revised)
            ELSE faceaccess_auth_internal.user_admin_profile_view(p_org,p_user) END;
        IF result IS NULL THEN RAISE EXCEPTION 'User mutation did not complete'; END IF;
    END operation;

    PERFORM faceaccess_auth_internal.user_admin_audit(p_org,p_actor,p_request,action_name,
        CASE WHEN result IS NOT NULL THEN p_user END,
        CASE WHEN result IS NOT NULL THEN jsonb_build_object('fields',fields,'role_id',role_id_value,
            'previous_active',prior_active,'active',new_active,'counts',counts) END);
    RETURN result;
END;
$body$;

CREATE FUNCTION faceaccess_api.admin_user_create(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,p_request uuid,
    p_role bigint,p_first text,p_last text,p_username text)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog,pg_temp SET row_security = on SET lock_timeout = '5s' AS $body$
    SELECT faceaccess_auth_internal.user_admin_write(p_org,p_sid,p_actor,p_exp,p_request,'CREATE',NULL,NULL,NULL,p_role,p_first,p_last,p_username,NULL,NULL);
$body$;

CREATE FUNCTION faceaccess_api.admin_user_profile(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,p_request uuid,
    p_user bigint,p_expected timestamptz,p_first text,p_last text,p_username text)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog,pg_temp SET row_security = on SET lock_timeout = '5s' AS $body$
    SELECT faceaccess_auth_internal.user_admin_write(p_org,p_sid,p_actor,p_exp,p_request,'PROFILE',p_user,p_expected,NULL,NULL,p_first,p_last,p_username,NULL,NULL);
$body$;

CREATE FUNCTION faceaccess_api.admin_user_lifecycle(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,p_request uuid,
    p_op text,p_user bigint,p_expected timestamptz,p_active boolean)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog,pg_temp SET row_security = on SET lock_timeout = '5s' AS $body$
    SELECT CASE WHEN p_op IN ('SUSPEND','REACTIVATE','SOFT_DELETE') THEN
        faceaccess_auth_internal.user_admin_write(p_org,p_sid,p_actor,p_exp,p_request,p_op,p_user,p_expected,p_active,NULL,NULL,NULL,NULL,NULL,NULL) END;
$body$;

CREATE FUNCTION faceaccess_api.admin_user_contact_write(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,p_request uuid,
    p_user bigint,p_expected timestamptz,p_channel text,p_envelope bytea)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog,pg_temp SET row_security = on SET lock_timeout = '5s' AS $body$
    SELECT faceaccess_auth_internal.user_admin_write(p_org,p_sid,p_actor,p_exp,p_request,'CONTACT_WRITE',p_user,p_expected,NULL,NULL,NULL,NULL,NULL,p_channel,p_envelope);
$body$;

CREATE FUNCTION faceaccess_api.admin_user_list(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,p_after bigint,p_active boolean,p_prefix text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog,pg_temp SET row_security = on SET lock_timeout = '5s' AS $body$
DECLARE actor record; request_id uuid := gen_random_uuid(); search_prefix text := lower(btrim(p_prefix));
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(p_org,request_id);
    SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF NOT ('manage_users'=ANY(actor.capabilities)) OR p_after IS NULL OR p_after<0
        OR p_prefix IS NOT NULL AND (length(p_prefix)>100 OR p_prefix ~ '[[:cntrl:]]' OR search_prefix='') THEN
        PERFORM faceaccess_auth_internal.user_admin_audit(p_org,p_actor,request_id,'admin_user_read_denied',NULL,NULL);
        RETURN NULL;
    END IF;
    RETURN (WITH eligible_roles AS MATERIALIZED (
        SELECT role_id FROM faceaccess.role r WHERE r.organization_id=p_org AND faceaccess_auth_internal.role_admin_subordinate(
            faceaccess_auth_internal.role_admin_current(p_org,r.role_id),actor.capabilities)
    ), page AS MATERIALIZED (
        SELECT u.user_id FROM faceaccess.app_user u JOIN eligible_roles r USING (role_id)
        WHERE u.organization_id=p_org AND u.user_id>p_after AND u.user_id<>p_actor AND u.deleted_at IS NULL
            AND u.is_active=coalesce(p_active,true) AND (search_prefix IS NULL OR starts_with(u.username,search_prefix)
                OR starts_with(lower(u.first_name),search_prefix) OR starts_with(lower(u.last_name),search_prefix))
            AND NOT faceaccess_auth_internal.user_admin_protected(p_org,u.user_id,u.created_at)
        ORDER BY u.user_id LIMIT 51
    ), visible AS (SELECT user_id FROM page ORDER BY user_id LIMIT 50)
    SELECT jsonb_build_object('users',coalesce(jsonb_agg(faceaccess_auth_internal.user_admin_profile_view(p_org,user_id)
        ORDER BY user_id),'[]'::jsonb),'next_after',CASE WHEN (SELECT count(*) FROM page)>50 THEN max(user_id) END) FROM visible);
END;
$body$;

CREATE FUNCTION faceaccess_api.admin_user_get(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,p_user bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog,pg_temp SET row_security = on SET lock_timeout = '5s' AS $body$
DECLARE actor record; result jsonb; request_id uuid := gen_random_uuid();
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(p_org,request_id);
    SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF 'manage_users'=ANY(actor.capabilities) THEN
        SELECT faceaccess_auth_internal.user_admin_profile_view(p_org,u.user_id) INTO result FROM faceaccess.app_user u
        WHERE u.organization_id=p_org AND u.user_id=p_user AND u.user_id<>p_actor AND u.deleted_at IS NULL
            AND faceaccess_auth_internal.role_admin_subordinate(faceaccess_auth_internal.role_admin_current(p_org,u.role_id),actor.capabilities)
            AND NOT faceaccess_auth_internal.user_admin_protected(p_org,u.user_id,u.created_at);
    END IF;
    IF result IS NULL THEN PERFORM faceaccess_auth_internal.user_admin_audit(p_org,p_actor,request_id,'admin_user_read_denied',NULL,NULL); END IF;
    RETURN result;
END;
$body$;

CREATE FUNCTION faceaccess_api.admin_user_contact_read(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,p_request uuid,
    p_user bigint,p_channel text)
RETURNS TABLE(envelope bytea,verified_at timestamptz) LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog,pg_temp SET row_security = on SET lock_timeout = '5s' AS $body$
DECLARE actor record; selected_role bigint; selected_active boolean;
BEGIN
    IF p_request IS NULL OR p_request='00000000-0000-0000-0000-000000000000' THEN RETURN; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_request);
    SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
    IF NOT FOUND THEN RETURN; END IF;
    IF 'manage_users'=ANY(actor.capabilities) AND clock_timestamp()<actor.verified_at+interval '5 minutes'
        AND p_channel IN ('EMAIL','WHATSAPP') AND NOT EXISTS (SELECT FROM faceaccess.audit_log a
            WHERE a.organization_id=p_org AND a.request_id=p_request AND starts_with(a.action,'admin_user_') AND a.outcome='SUCCESS') THEN
        SELECT CASE p_channel WHEN 'EMAIL' THEN u.email_encrypted ELSE u.phone_encrypted END,
            CASE p_channel WHEN 'EMAIL' THEN u.email_verified_at ELSE u.phone_verified_at END,u.role_id,u.is_active
        INTO envelope,verified_at,selected_role,selected_active FROM faceaccess.app_user u
        WHERE u.organization_id=p_org AND u.user_id=p_user AND u.user_id<>p_actor AND u.deleted_at IS NULL
            AND faceaccess_auth_internal.role_admin_subordinate(faceaccess_auth_internal.role_admin_current(p_org,u.role_id),actor.capabilities)
            AND NOT faceaccess_auth_internal.user_admin_protected(p_org,u.user_id,u.created_at);
    END IF;
    IF selected_role IS NULL THEN
        PERFORM faceaccess_auth_internal.user_admin_audit(p_org,p_actor,p_request,'admin_user_contact_read',NULL,NULL);
        RETURN;
    END IF;
    PERFORM faceaccess_auth_internal.user_admin_audit(p_org,p_actor,p_request,'admin_user_contact_read',p_user,
        jsonb_build_object('role_id',selected_role,'previous_active',selected_active,'active',selected_active,
            'fields',ARRAY[lower(p_channel)],'counts','{}'::jsonb));
    RETURN NEXT;
END;
$body$;

GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.user_admin_cancel_open(bigint,bigint,bigint,boolean,boolean,timestamptz),
    faceaccess_auth_internal.user_admin_cancel_notifications(bigint,bigint,text,boolean,timestamptz),
    faceaccess_auth_internal.user_admin_lifecycle_effects(bigint,bigint,boolean,timestamptz),
    faceaccess_auth_internal.user_admin_audit(bigint,bigint,uuid,text,bigint,jsonb),
    faceaccess_auth_internal.user_admin_protected(bigint,bigint,timestamptz),
    faceaccess_auth_internal.user_admin_profile_view(bigint,bigint),
    faceaccess_auth_internal.user_admin_contact_envelope(bytea),
    faceaccess_auth_internal.user_admin_write(bigint,bigint,bigint,bigint,uuid,text,bigint,timestamptz,boolean,bigint,text,text,text,text,bytea)
    TO faceaccess_user_admin_owner;

GRANT CREATE ON SCHEMA faceaccess_api,faceaccess_auth_internal TO faceaccess_user_admin_owner;
ALTER FUNCTION faceaccess_auth_internal.user_admin_role_open_invalidate() OWNER TO faceaccess_user_admin_owner;
DO $apis$
DECLARE signature regprocedure;
BEGIN
    FOREACH signature IN ARRAY ARRAY[
        'faceaccess_api.admin_user_create(bigint,bigint,bigint,bigint,uuid,bigint,text,text,text)'::regprocedure,
        'faceaccess_api.admin_user_profile(bigint,bigint,bigint,bigint,uuid,bigint,timestamptz,text,text,text)'::regprocedure,
        'faceaccess_api.admin_user_lifecycle(bigint,bigint,bigint,bigint,uuid,text,bigint,timestamptz,boolean)'::regprocedure,
        'faceaccess_api.admin_user_contact_write(bigint,bigint,bigint,bigint,uuid,bigint,timestamptz,text,bytea)'::regprocedure,
        'faceaccess_api.admin_user_contact_read(bigint,bigint,bigint,bigint,uuid,bigint,text)'::regprocedure,
        'faceaccess_api.admin_user_get(bigint,bigint,bigint,bigint,bigint)'::regprocedure,
        'faceaccess_api.admin_user_list(bigint,bigint,bigint,bigint,bigint,boolean,text)'::regprocedure
    ] LOOP
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO faceaccess_user_admin',signature);
        EXECUTE format('ALTER FUNCTION %s OWNER TO faceaccess_user_admin_owner',signature);
    END LOOP;
END;
$apis$;
REVOKE CREATE ON SCHEMA faceaccess_api,faceaccess_auth_internal FROM faceaccess_user_admin_owner;
