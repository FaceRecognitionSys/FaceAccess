-- Step 55.1. Restrictive tenant policies from 0006 remain in force.
GRANT USAGE ON SCHEMA faceaccess,faceaccess_api,faceaccess_auth_internal TO faceaccess_history_reader_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_history_reader;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess.set_tenant_context(bigint),
    faceaccess_auth_internal.enter_activation(bigint,uuid),faceaccess_auth_internal.valid_activation_audit(text,jsonb)
    TO faceaccess_history_reader_owner;
SET LOCAL ROLE faceaccess_login_session_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.role_admin_live(bigint,bigint,bigint,bigint) TO faceaccess_history_reader_owner;
SET LOCAL ROLE faceaccess_owner;

GRANT SELECT (organization_id,access_log_id,occurred_at,recorded_at,location_time_zone,user_id,user_anonymized_at,
    access_point_id,device_id,result,reason_code,authentication_method,liveness_result)
    ON faceaccess.access_log TO faceaccess_history_reader_owner;
GRANT SELECT (organization_id,audit_log_id,occurred_at,actor_type,actor_user_id,action,target_type,outcome),
    INSERT (organization_id,actor_user_id,actor_type,action,target_type,outcome,request_id)
    ON faceaccess.audit_log TO faceaccess_history_reader_owner;
CREATE POLICY step55_access_read ON faceaccess.access_log FOR SELECT TO faceaccess_history_reader_owner USING (true);
CREATE POLICY step55_audit_read ON faceaccess.audit_log FOR SELECT TO faceaccess_history_reader_owner USING (true);
CREATE POLICY step55_read_receipt_insert ON faceaccess.audit_log FOR INSERT TO faceaccess_history_reader_owner
    WITH CHECK (actor_type='USER' AND actor_user_id>0 AND outcome='SUCCESS' AND request_id IS NOT NULL
        AND target_id IS NULL AND ip_address IS NULL AND metadata='{}'::jsonb
        AND ((action='admin_access_history_read' AND target_type='access_log')
          OR (action='admin_audit_history_read' AND target_type='audit_log')));
CREATE POLICY step55_read_receipt_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (action NOT IN ('admin_access_history_read','admin_audit_history_read')
        OR current_user='faceaccess_history_reader_owner');
CREATE POLICY step55_read_receipt_update ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (action NOT IN ('admin_access_history_read','admin_audit_history_read'))
    WITH CHECK (action NOT IN ('admin_access_history_read','admin_audit_history_read'));
CREATE POLICY step55_read_receipt_delete ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (action NOT IN ('admin_access_history_read','admin_audit_history_read'));

CREATE INDEX access_log_tenant_history_idx ON faceaccess.access_log (organization_id,occurred_at DESC,access_log_id DESC);
CREATE INDEX audit_log_tenant_history_idx ON faceaccess.audit_log (organization_id,occurred_at DESC,audit_log_id DESC);

CREATE FUNCTION faceaccess_auth_internal.history_allowed(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,p_cap text)
RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT EXISTS (SELECT FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp) live
        WHERE p_cap=ANY(live.capabilities) AND clock_timestamp()<live.verified_at+interval '5 minutes');
$body$;
REVOKE ALL ON FUNCTION faceaccess_auth_internal.history_allowed(bigint,bigint,bigint,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.history_allowed(bigint,bigint,bigint,bigint,text) TO faceaccess_history_reader_owner;

GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_history_reader_owner;

CREATE FUNCTION faceaccess_api.admin_access_history(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,
    p_from timestamptz,p_to timestamptz,p_after_at timestamptz,p_after_id bigint,p_user bigint,p_point bigint,p_result text,p_method text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='1s' SET timezone='UTC' AS $body$
DECLARE request uuid := gen_random_uuid(); page_result jsonb;
BEGIN
    IF (p_org>0 AND isfinite(p_from) AND isfinite(p_to) AND p_from<p_to) IS NOT TRUE THEN RETURN NULL; END IF;
    IF p_to-p_from>interval '31 days' OR (p_after_at IS NULL)<>(p_after_id IS NULL)
        OR p_after_at IS NOT NULL AND NOT (p_after_at>=p_from AND p_after_at<p_to AND p_after_id>0)
        THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,request);
    IF NOT faceaccess_auth_internal.history_allowed(p_org,p_sid,p_actor,p_exp,'view_access_logs') THEN RETURN NULL; END IF;

    WITH page AS MATERIALIZED (
        SELECT access_log_id,occurred_at,recorded_at,left(location_time_zone,128) AS location_time_zone,user_id,
            user_anonymized_at IS NOT NULL AS anonymized,access_point_id,device_id,result,
            CASE WHEN reason_code IN ('EFFECTIVE_PERMISSION','NO_EFFECTIVE_PERMISSION') THEN reason_code END AS reason_code,
            authentication_method,liveness_result
        FROM faceaccess.access_log
        WHERE organization_id=p_org AND occurred_at>=p_from AND occurred_at<p_to
          AND (occurred_at,access_log_id)<(coalesce(p_after_at,p_to),coalesce(p_after_id,0))
          AND (p_user IS NULL OR user_id=p_user) AND (p_point IS NULL OR access_point_id=p_point)
          AND (p_result IS NULL OR result=p_result) AND (p_method IS NULL OR authentication_method=p_method)
        ORDER BY occurred_at DESC,access_log_id DESC LIMIT 51
    ), visible AS MATERIALIZED (
        SELECT * FROM page ORDER BY occurred_at DESC,access_log_id DESC LIMIT 50
    )
    SELECT jsonb_build_object('items',
        coalesce((SELECT jsonb_agg(to_jsonb(v) ORDER BY v.occurred_at DESC,v.access_log_id DESC) FROM visible v),'[]'::jsonb),
        'next_cursor',CASE WHEN (SELECT count(*) FROM page)>50 THEN
            (SELECT jsonb_build_object('occurred_at',occurred_at,'record_id',access_log_id)
             FROM visible ORDER BY occurred_at,access_log_id LIMIT 1) END)
        INTO page_result;

    INSERT INTO faceaccess.audit_log(organization_id,actor_user_id,actor_type,action,target_type,outcome,request_id)
    VALUES(p_org,p_actor,'USER','admin_access_history_read','access_log','SUCCESS',request);
    IF NOT faceaccess_auth_internal.history_allowed(p_org,p_sid,p_actor,p_exp,'view_access_logs') THEN
        RAISE EXCEPTION 'History authorization expired';
    END IF;
    RETURN page_result;
END;
$body$;
REVOKE ALL ON FUNCTION faceaccess_api.admin_access_history(bigint,bigint,bigint,bigint,timestamptz,timestamptz,timestamptz,bigint,bigint,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.admin_access_history(bigint,bigint,bigint,bigint,timestamptz,timestamptz,timestamptz,bigint,bigint,bigint,text,text) TO faceaccess_history_reader;
ALTER FUNCTION faceaccess_api.admin_access_history(bigint,bigint,bigint,bigint,timestamptz,timestamptz,timestamptz,bigint,bigint,bigint,text,text) OWNER TO faceaccess_history_reader_owner;

CREATE FUNCTION faceaccess_api.admin_audit_history(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,
    p_from timestamptz,p_to timestamptz,p_after_at timestamptz,p_after_id bigint,p_action text,p_outcome text,p_actor_type text,p_actor_user bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='1s' SET timezone='UTC' AS $body$
DECLARE request uuid := gen_random_uuid(); page_result jsonb;
BEGIN
    IF (p_org>0 AND isfinite(p_from) AND isfinite(p_to) AND p_from<p_to) IS NOT TRUE THEN RETURN NULL; END IF;
    IF p_to-p_from>interval '31 days' OR (p_after_at IS NULL)<>(p_after_id IS NULL)
        OR p_after_at IS NOT NULL AND NOT (p_after_at>=p_from AND p_after_at<p_to AND p_after_id>0)
        THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,request);
    IF NOT faceaccess_auth_internal.history_allowed(p_org,p_sid,p_actor,p_exp,'view_audit_logs') THEN RETURN NULL; END IF;

    WITH page AS MATERIALIZED (
        SELECT audit_log_id,occurred_at,actor_type,actor_user_id,action,target_type,outcome
        FROM faceaccess.audit_log
        WHERE organization_id=p_org AND occurred_at>=p_from AND occurred_at<p_to
          AND (occurred_at,audit_log_id)<(coalesce(p_after_at,p_to),coalesce(p_after_id,0))
          AND action IN ('admin_role_assigned','admin_role_created','admin_role_deleted','admin_role_updated',
              'admin_user_create','admin_user_profile','admin_user_suspend','admin_user_reactivate',
              'admin_user_soft_delete','admin_user_contact_read','admin_user_contact_write','admin_facility_create',
              'admin_facility_update','admin_facility_deactivate','admin_entitlement_plan_create','admin_entitlement_plan_update',
              'admin_entitlement_plan_retire','admin_entitlement_term_create','admin_entitlement_term_renew','admin_entitlement_term_suspend',
              'admin_entitlement_term_revoke','admin_permission_create','admin_permission_update','admin_permission_suspend',
              'admin_permission_revoke','admin_device_register','admin_device_update','admin_device_retire',
              'admin_device_authorize-enrollment','bio52_consent_grant','bio52_consent_renew','bio52_consent_withdraw',
              'bio52_template_enroll','bio52_template_remove','admin_access_history_read','admin_audit_history_read')
          AND target_type IN ('role','app_user','location','zone','access_point','access_plan','user_access_plan','permission','device','biometric_consent','face_data','access_log','audit_log')
          AND (p_action IS NULL OR action=p_action) AND (p_outcome IS NULL OR outcome=p_outcome)
          AND (p_actor_type IS NULL OR actor_type=p_actor_type) AND (p_actor_user IS NULL OR actor_user_id=p_actor_user)
        ORDER BY occurred_at DESC,audit_log_id DESC LIMIT 51
    ), visible AS MATERIALIZED (
        SELECT * FROM page ORDER BY occurred_at DESC,audit_log_id DESC LIMIT 50
    )
    SELECT jsonb_build_object('items',
        coalesce((SELECT jsonb_agg(to_jsonb(v) ORDER BY v.occurred_at DESC,v.audit_log_id DESC) FROM visible v),'[]'::jsonb),
        'next_cursor',CASE WHEN (SELECT count(*) FROM page)>50 THEN
            (SELECT jsonb_build_object('occurred_at',occurred_at,'record_id',audit_log_id)
             FROM visible ORDER BY occurred_at,audit_log_id LIMIT 1) END)
        INTO page_result;

    INSERT INTO faceaccess.audit_log(organization_id,actor_user_id,actor_type,action,target_type,outcome,request_id)
    VALUES(p_org,p_actor,'USER','admin_audit_history_read','audit_log','SUCCESS',request);
    IF NOT faceaccess_auth_internal.history_allowed(p_org,p_sid,p_actor,p_exp,'view_audit_logs') THEN
        RAISE EXCEPTION 'History authorization expired';
    END IF;
    RETURN page_result;
END;
$body$;
REVOKE ALL ON FUNCTION faceaccess_api.admin_audit_history(bigint,bigint,bigint,bigint,timestamptz,timestamptz,timestamptz,bigint,text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.admin_audit_history(bigint,bigint,bigint,bigint,timestamptz,timestamptz,timestamptz,bigint,text,text,text,bigint) TO faceaccess_history_reader;
ALTER FUNCTION faceaccess_api.admin_audit_history(bigint,bigint,bigint,bigint,timestamptz,timestamptz,timestamptz,bigint,text,text,text,bigint) OWNER TO faceaccess_history_reader_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_history_reader_owner;
