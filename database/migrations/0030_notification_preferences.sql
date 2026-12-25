-- Step 75. Independently verified destinations and consent, without transport privileges.
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_notify_preferences,faceaccess_notify_verify,faceaccess_notify_history;
GRANT USAGE ON SCHEMA faceaccess,faceaccess_api,faceaccess_auth_internal
    TO faceaccess_notify_preferences_owner,faceaccess_notify_verify_owner,faceaccess_notify_history_owner;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess.set_tenant_context(bigint),
    faceaccess_auth_internal.enter_activation(bigint,uuid),faceaccess_auth_internal.valid_activation_audit(text,jsonb)
    TO faceaccess_notify_preferences_owner,faceaccess_notify_verify_owner,faceaccess_notify_history_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.history_allowed(bigint,bigint,bigint,bigint,text) TO faceaccess_notify_history_owner;
SET LOCAL ROLE faceaccess_login_session_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.role_admin_live(bigint,bigint,bigint,bigint) TO faceaccess_notify_history_owner;
SET LOCAL ROLE faceaccess_owner;

GRANT SELECT (organization_id,is_active,deleted_at) ON faceaccess.organization TO faceaccess_notify_preferences_owner,faceaccess_notify_verify_owner;
GRANT SELECT (organization_id,user_id,is_active,deleted_at,role_id,email_verified_at,phone_verified_at)
    ON faceaccess.app_user TO faceaccess_notify_preferences_owner;
GRANT SELECT (organization_id,user_id,is_active,deleted_at,email_encrypted,phone_encrypted,email_verified_at,phone_verified_at),
    UPDATE (email_verified_at,phone_verified_at) ON faceaccess.app_user TO faceaccess_notify_verify_owner;
GRANT SELECT (organization_id,role_id,capability_code) ON faceaccess.role_capability TO faceaccess_notify_preferences_owner;
GRANT SELECT, INSERT, UPDATE (is_enabled,opt_in_at,opt_out_at,consent_revision,policy_version,updated_at)
    ON faceaccess.notification_preference TO faceaccess_notify_preferences_owner;
GRANT USAGE ON SEQUENCE faceaccess.notification_preference_preference_id_seq TO faceaccess_notify_preferences_owner;
GRANT SELECT (organization_id,user_id,channel,event_type,status),
    UPDATE (status,cancelled_at,next_attempt_at,claim_id,claimed_until)
    ON faceaccess.notification TO faceaccess_notify_preferences_owner;
GRANT SELECT (organization_id,notification_id,channel,event_type,status,event_at,created_at,sent_at,delivered_at,cancelled_at,attempt_count)
    ON faceaccess.notification TO faceaccess_notify_history_owner;

CREATE POLICY step75_org_read ON faceaccess.organization FOR SELECT TO faceaccess_notify_preferences_owner,faceaccess_notify_verify_owner USING (true);
CREATE POLICY step75_user_read ON faceaccess.app_user FOR SELECT TO faceaccess_notify_preferences_owner,faceaccess_notify_verify_owner USING (true);
CREATE POLICY step75_verified_write ON faceaccess.app_user FOR UPDATE TO faceaccess_notify_verify_owner USING (true) WITH CHECK (true);
CREATE POLICY step75_role_read ON faceaccess.role_capability FOR SELECT TO faceaccess_notify_preferences_owner USING (true);
CREATE POLICY step75_preference_read ON faceaccess.notification_preference FOR SELECT TO faceaccess_notify_preferences_owner USING (true);
CREATE POLICY step75_preference_insert ON faceaccess.notification_preference FOR INSERT TO faceaccess_notify_preferences_owner WITH CHECK (true);
CREATE POLICY step75_preference_write ON faceaccess.notification_preference FOR UPDATE TO faceaccess_notify_preferences_owner USING (true) WITH CHECK (true);
CREATE POLICY step75_job_read ON faceaccess.notification FOR SELECT TO faceaccess_notify_preferences_owner,faceaccess_notify_history_owner USING (true);
CREATE POLICY step75_job_cancel ON faceaccess.notification FOR UPDATE TO faceaccess_notify_preferences_owner
    USING (status IN ('PENDING','RETRY','PROCESSING')) WITH CHECK (status='CANCELLED');

GRANT SELECT (organization_id,actor_user_id,action,request_id,metadata), INSERT
    (organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,request_id,metadata)
    ON faceaccess.audit_log TO faceaccess_notify_preferences_owner,faceaccess_notify_verify_owner,faceaccess_notify_history_owner;
CREATE POLICY step75_receipt_read ON faceaccess.audit_log FOR SELECT
    TO faceaccess_notify_preferences_owner,faceaccess_notify_verify_owner,faceaccess_notify_history_owner
    USING (action IN ('notification_preference_changed','notification_destination_verified','notification_history_read'));
CREATE POLICY step75_receipt_append ON faceaccess.audit_log FOR INSERT
    TO faceaccess_notify_preferences_owner,faceaccess_notify_verify_owner,faceaccess_notify_history_owner
    WITH CHECK (actor_type='USER' AND actor_user_id>0 AND outcome='SUCCESS' AND request_id IS NOT NULL AND
       CASE action WHEN 'notification_preference_changed' THEN current_user='faceaccess_notify_preferences_owner'
       WHEN 'notification_destination_verified' THEN current_user='faceaccess_notify_verify_owner'
       WHEN 'notification_history_read' THEN current_user='faceaccess_notify_history_owner' ELSE false END);
CREATE POLICY step75_receipt_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC WITH CHECK (
    CASE action WHEN 'notification_preference_changed' THEN current_user='faceaccess_notify_preferences_owner'
    WHEN 'notification_destination_verified' THEN current_user='faceaccess_notify_verify_owner'
    WHEN 'notification_history_read' THEN current_user='faceaccess_notify_history_owner' ELSE true END);
CREATE POLICY step75_receipt_immutable ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (action NOT IN ('notification_preference_changed','notification_destination_verified','notification_history_read'))
    WITH CHECK (action NOT IN ('notification_preference_changed','notification_destination_verified','notification_history_read'));
CREATE POLICY step75_receipt_retained ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (action NOT IN ('notification_preference_changed','notification_destination_verified','notification_history_read'));
CREATE UNIQUE INDEX step75_notification_receipt_once ON faceaccess.audit_log (organization_id,request_id)
    WHERE action IN ('notification_preference_changed','notification_destination_verified','notification_history_read');

CREATE FUNCTION faceaccess_auth_internal.notification_event_allowed(p_org bigint,p_user bigint,p_role bigint,p_event text)
RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT p_event IN ('SUBSCRIPTION_EXPIRING','SUBSCRIPTION_EXPIRED','SUBSCRIPTION_RENEWED','ACCESS_GRANTED','ACCESS_DENIED')
        OR p_event IN ('SUSPICIOUS_ACCESS','SPOOFING_DETECTED','GATE_FAULT') AND EXISTS (
            SELECT FROM faceaccess.role_capability WHERE organization_id=p_org AND role_id=p_role AND capability_code='receive_security_alerts')
$body$;
REVOKE ALL ON FUNCTION faceaccess_auth_internal.notification_event_allowed(bigint,bigint,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.notification_event_allowed(bigint,bigint,bigint,text) TO faceaccess_notify_preferences_owner;

CREATE FUNCTION faceaccess_api.subject_notification_preferences(p_org bigint,p_user bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='1s' AS $body$
DECLARE subject record;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(p_org,gen_random_uuid());
    SELECT u.role_id,u.email_verified_at,u.phone_verified_at INTO subject
      FROM faceaccess.app_user u JOIN faceaccess.organization o USING (organization_id)
      WHERE u.organization_id=p_org AND u.user_id=p_user AND u.deleted_at IS NULL AND o.deleted_at IS NULL;
    IF NOT FOUND THEN RETURN NULL; END IF;
    RETURN jsonb_build_object('items',(SELECT jsonb_agg(jsonb_build_object('channel',c.channel,'event_type',e.event,
        'enabled',coalesce(p.is_enabled,false),'revision',coalesce(p.consent_revision,0),
        'verified',CASE c.channel WHEN 'EMAIL' THEN subject.email_verified_at IS NOT NULL ELSE subject.phone_verified_at IS NOT NULL END,
        'eligible',faceaccess_auth_internal.notification_event_allowed(p_org,p_user,subject.role_id,e.event),
        'opt_in_at',p.opt_in_at,'opt_out_at',p.opt_out_at,'policy_version',p.policy_version) ORDER BY e.event,c.channel)
        FROM unnest(ARRAY['EMAIL','WHATSAPP']) c(channel)
        CROSS JOIN unnest(ARRAY['SUBSCRIPTION_EXPIRING','SUBSCRIPTION_EXPIRED','SUBSCRIPTION_RENEWED','ACCESS_GRANTED','ACCESS_DENIED',
                               'SUSPICIOUS_ACCESS','SPOOFING_DETECTED','GATE_FAULT']) e(event)
        LEFT JOIN faceaccess.notification_preference p ON p.organization_id=p_org AND p.user_id=p_user
            AND p.channel=c.channel AND p.event_type=e.event
        WHERE p.preference_id IS NOT NULL OR faceaccess_auth_internal.notification_event_allowed(p_org,p_user,subject.role_id,e.event)));
END;
$body$;

CREATE FUNCTION faceaccess_api.change_notification_preference(p_org bigint,p_user bigint,p_until timestamptz,p_request uuid,p_channel text,
    p_event text,p_revision bigint,p_enable boolean)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='1s' AS $body$
DECLARE subject record; prior record; moment timestamptz; affected bigint; revision bigint;
BEGIN
    IF (p_user>0 AND p_request<>'00000000-0000-0000-0000-000000000000' AND p_revision>=0 AND p_enable IS NOT NULL
      AND p_channel IN ('EMAIL','WHATSAPP') AND p_event IN ('SUBSCRIPTION_EXPIRING','SUBSCRIPTION_EXPIRED','SUBSCRIPTION_RENEWED',
           'ACCESS_GRANTED','ACCESS_DENIED','SUSPICIOUS_ACCESS','SPOOFING_DETECTED','GATE_FAULT')) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_request);
    IF (isfinite(p_until) AND clock_timestamp()<p_until) IS NOT TRUE THEN RETURN NULL; END IF;
    SELECT u.role_id,u.is_active AND o.is_active AS active,u.email_verified_at,u.phone_verified_at INTO subject
        FROM faceaccess.app_user u JOIN faceaccess.organization o USING (organization_id)
        WHERE u.organization_id=p_org AND u.user_id=p_user AND u.deleted_at IS NULL AND o.deleted_at IS NULL;
    IF NOT FOUND THEN RETURN NULL; END IF;
    SELECT preference_id,consent_revision,is_enabled,opt_out_at INTO prior FROM faceaccess.notification_preference
        WHERE organization_id=p_org AND user_id=p_user AND channel=p_channel AND event_type=p_event FOR UPDATE;
    IF coalesce(prior.consent_revision,0)<>p_revision OR (NOT p_enable AND p_revision=0 AND prior.preference_id IS NULL)
        OR p_enable AND (NOT subject.active OR NOT faceaccess_auth_internal.notification_event_allowed(p_org,p_user,subject.role_id,p_event)
            OR CASE p_channel WHEN 'EMAIL' THEN subject.email_verified_at ELSE subject.phone_verified_at END IS NULL)
        OR EXISTS (SELECT FROM faceaccess.audit_log WHERE organization_id=p_org AND request_id=p_request
                   AND action='notification_preference_changed') THEN RETURN NULL; END IF;
    IF prior.is_enabled IS NOT DISTINCT FROM p_enable THEN RETURN jsonb_build_object('revision',p_revision); END IF;
    moment := clock_timestamp();
    IF p_enable AND prior.opt_out_at IS NOT NULL AND moment<=prior.opt_out_at THEN RETURN NULL; END IF;
    INSERT INTO faceaccess.notification_preference (organization_id,user_id,channel,event_type,is_enabled,opt_in_at,
        opt_out_at,consent_revision,policy_version,updated_at)
    VALUES(p_org,p_user,p_channel,p_event,p_enable,CASE WHEN p_enable THEN moment END,
        CASE WHEN NOT p_enable THEN moment END,1,CASE WHEN p_enable THEN 'notifications-isolated-v1' END,moment)
    ON CONFLICT (organization_id,user_id,channel,event_type) DO UPDATE SET
        is_enabled=p_enable,opt_in_at=CASE WHEN p_enable THEN moment ELSE notification_preference.opt_in_at END,
        opt_out_at=CASE WHEN NOT p_enable THEN moment ELSE notification_preference.opt_out_at END,
        consent_revision=notification_preference.consent_revision+1,
        policy_version=coalesce(EXCLUDED.policy_version,notification_preference.policy_version),updated_at=moment
    RETURNING consent_revision INTO revision;
    UPDATE faceaccess.notification SET status='CANCELLED',cancelled_at=moment,claim_id=NULL,claimed_until=NULL,next_attempt_at=NULL
        WHERE organization_id=p_org AND user_id=p_user AND channel=p_channel AND event_type=p_event
        AND status IN ('PENDING','RETRY','PROCESSING');
    GET DIAGNOSTICS affected=ROW_COUNT;
    INSERT INTO faceaccess.audit_log (organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,request_id,metadata)
    VALUES(p_org,'USER',p_user,'notification_preference_changed','app_user',p_user,'SUCCESS',p_request,
        jsonb_build_object('channel',p_channel,'event_type',p_event,'revision',revision,'enabled',p_enable,'cancelled',affected));
    RETURN jsonb_build_object('revision',revision);
END;
$body$;

CREATE FUNCTION faceaccess_api.notification_destination(p_org bigint,p_user bigint,p_channel text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET lock_timeout='1s' AS $body$
DECLARE envelope bytea;
BEGIN
    IF (p_channel IN ('EMAIL','WHATSAPP')) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,gen_random_uuid());
    SELECT CASE p_channel WHEN 'EMAIL' THEN u.email_encrypted ELSE u.phone_encrypted END INTO envelope
      FROM faceaccess.app_user u JOIN faceaccess.organization o USING (organization_id)
      WHERE u.organization_id=p_org AND u.user_id=p_user AND u.is_active AND u.deleted_at IS NULL AND o.is_active AND o.deleted_at IS NULL;
    IF envelope IS NULL THEN RETURN NULL; END IF;
    RETURN jsonb_build_object('envelope',replace(encode(envelope,'base64'),E'\n',''));
END;
$body$;

CREATE FUNCTION faceaccess_api.verify_notification_destination(p_org bigint,p_user bigint,p_until timestamptz,p_request uuid,p_channel text,p_digest bytea)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET lock_timeout='1s' AS $body$
DECLARE target bigint;
BEGIN
    IF (p_request<>'00000000-0000-0000-0000-000000000000' AND p_channel IN ('EMAIL','WHATSAPP') AND octet_length(p_digest)=32)
        IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_request);
    IF (isfinite(p_until) AND clock_timestamp()<p_until) IS NOT TRUE THEN RETURN NULL; END IF;
    IF EXISTS (SELECT FROM faceaccess.audit_log WHERE organization_id=p_org AND request_id=p_request AND action='notification_destination_verified')
      OR NOT EXISTS (SELECT FROM faceaccess.organization WHERE organization_id=p_org AND is_active AND deleted_at IS NULL) THEN RETURN NULL; END IF;
    UPDATE faceaccess.app_user SET email_verified_at=CASE WHEN p_channel='EMAIL' THEN clock_timestamp() ELSE email_verified_at END,
        phone_verified_at=CASE WHEN p_channel='WHATSAPP' THEN clock_timestamp() ELSE phone_verified_at END
        WHERE organization_id=p_org AND user_id=p_user AND is_active AND deleted_at IS NULL
        AND sha256(CASE p_channel WHEN 'EMAIL' THEN email_encrypted ELSE phone_encrypted END)=p_digest RETURNING user_id INTO target;
    IF NOT FOUND THEN RETURN NULL; END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,request_id,metadata)
        VALUES(p_org,'USER',p_user,'notification_destination_verified','app_user',p_user,'SUCCESS',p_request,jsonb_build_object('channel',p_channel));
    RETURN '{"verified":true}'::jsonb;
END;
$body$;

CREATE FUNCTION faceaccess_api.admin_notification_history(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,
    p_cursor uuid,p_channel text,p_status text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='1s' AS $body$
DECLARE request uuid := gen_random_uuid(); after_id bigint; next_id bigint; items jsonb; binding jsonb;
BEGIN
    IF p_channel IS NOT NULL AND p_channel NOT IN ('EMAIL','WHATSAPP') OR p_status IS NOT NULL
       AND p_status NOT IN ('PENDING','PROCESSING','RETRY','SENT','DELIVERED','FAILED','CANCELLED') THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,request);
    IF NOT faceaccess_auth_internal.history_allowed(p_org,p_sid,p_actor,p_exp,'view_notification_history') THEN RETURN NULL; END IF;
    binding:=jsonb_build_object('channel',p_channel,'status',p_status,'session',p_sid);
    IF p_cursor IS NOT NULL THEN
        SELECT (metadata->>'next_id')::bigint INTO after_id FROM faceaccess.audit_log WHERE organization_id=p_org
            AND actor_user_id=p_actor AND action='notification_history_read' AND request_id=p_cursor AND metadata-'next_id'=binding;
        IF after_id IS NULL THEN RETURN NULL; END IF;
    END IF;
    WITH page AS MATERIALIZED (
        SELECT notification_id,channel,event_type,status,event_at,created_at,sent_at,delivered_at,cancelled_at,attempt_count
        FROM faceaccess.notification WHERE organization_id=p_org AND (after_id IS NULL OR notification_id<after_id)
            AND (p_channel IS NULL OR channel=p_channel) AND (p_status IS NULL OR status=p_status)
        ORDER BY notification_id DESC LIMIT 51
    ), visible AS (SELECT * FROM page ORDER BY notification_id DESC LIMIT 50)
    SELECT coalesce(jsonb_agg(to_jsonb(visible) ORDER BY notification_id DESC),'[]'::jsonb),
        CASE WHEN (SELECT count(*) FROM page)>50 THEN min(notification_id) END INTO items,next_id FROM visible;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,outcome,request_id,metadata)
        VALUES(p_org,'USER',p_actor,'notification_history_read','notification','SUCCESS',request,binding||jsonb_build_object('next_id',next_id));
    RETURN jsonb_build_object('items',items,'next_cursor',CASE WHEN next_id IS NOT NULL THEN request END);
END;
$body$;

DO $grants$
DECLARE item record;
BEGIN
    FOR item IN SELECT * FROM (VALUES
      ('subject_notification_preferences(bigint,bigint)','faceaccess_notify_preferences'),
      ('change_notification_preference(bigint,bigint,timestamptz,uuid,text,text,bigint,boolean)','faceaccess_notify_preferences'),
      ('notification_destination(bigint,bigint,text)','faceaccess_notify_verify'),
      ('verify_notification_destination(bigint,bigint,timestamptz,uuid,text,bytea)','faceaccess_notify_verify'),
      ('admin_notification_history(bigint,bigint,bigint,bigint,uuid,text,text)','faceaccess_notify_history')
    ) AS entries(signature,service) LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION faceaccess_api.%s FROM PUBLIC',item.signature);
        EXECUTE format('GRANT EXECUTE ON FUNCTION faceaccess_api.%s TO %I',item.signature,item.service);
        EXECUTE format('GRANT CREATE ON SCHEMA faceaccess_api TO %I',item.service||'_owner');
        EXECUTE format('ALTER FUNCTION faceaccess_api.%s OWNER TO %I',item.signature,item.service||'_owner');
        EXECUTE format('REVOKE CREATE ON SCHEMA faceaccess_api FROM %I',item.service||'_owner');
    END LOOP;
END;
$grants$;
