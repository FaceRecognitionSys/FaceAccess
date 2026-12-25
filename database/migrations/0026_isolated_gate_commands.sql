-- Step 62.1. Isolated commands, with no hardware transport.
CREATE UNIQUE INDEX step62_command_once ON faceaccess.gate_command(organization_id,access_log_id)
    WHERE source='AUTOMATIC' AND command_type='OPEN' AND access_log_id IS NOT NULL;

GRANT USAGE ON SCHEMA faceaccess,faceaccess_api,faceaccess_auth_internal TO faceaccess_gate_command_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_gate_simulator;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess_auth_internal.valid_activation_audit(text,jsonb),
    faceaccess_auth_internal.permission_zone_valid(text),
    faceaccess_auth_internal.permission_period(text,timestamptz,timestamptz,timestamptz),
    faceaccess_auth_internal.permission_schedule_matches(timestamptz,text,time,time),
    faceaccess_auth_internal.permission_applies(bigint,bigint,bigint,timestamptz)
    TO faceaccess_gate_command_owner;
SET LOCAL ROLE faceaccess_device_identity_owner;
GRANT EXECUTE ON FUNCTION faceaccess_api.verify_device(bigint,bigint,bytea,timestamptz) TO faceaccess_gate_command_owner;
SET LOCAL ROLE faceaccess_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.device_point_active(bigint,bigint),
    faceaccess_auth_internal.bio58_current_consent(bigint,bigint,bigint,timestamptz)
    TO faceaccess_gate_command_owner;

GRANT SELECT (organization_id,is_active,deleted_at) ON faceaccess.organization TO faceaccess_gate_command_owner;
GRANT SELECT (organization_id,user_id,is_active,deleted_at) ON faceaccess.app_user TO faceaccess_gate_command_owner;
GRANT SELECT (organization_id,access_point_id,zone_id,is_active) ON faceaccess.access_point TO faceaccess_gate_command_owner;
GRANT SELECT (organization_id,zone_id,location_id,is_active) ON faceaccess.zone TO faceaccess_gate_command_owner;
GRANT SELECT (organization_id,location_id,time_zone,is_active) ON faceaccess.location TO faceaccess_gate_command_owner;
GRANT SELECT (organization_id,device_id,access_point_id,device_type,is_active,revoked_at,certificate_fingerprint)
    ON faceaccess.device TO faceaccess_gate_command_owner;
GRANT SELECT (organization_id,device_id,access_point_id,state,fingerprint)
    ON faceaccess_auth_internal.device_enrollment TO faceaccess_gate_command_owner;
GRANT SELECT (organization_id,user_id,plan_id,zone_id,start_at,end_at,start_time,end_time,status)
    ON faceaccess.permission TO faceaccess_gate_command_owner;
GRANT SELECT (organization_id,plan_id,is_active,deleted_at) ON faceaccess.access_plan TO faceaccess_gate_command_owner;
GRANT SELECT (organization_id,plan_id,user_id,start_at,end_at,status) ON faceaccess.user_access_plan TO faceaccess_gate_command_owner;
GRANT SELECT (organization_id,user_id,credential_id,credential_type,expires_at,revoked_at,locked_until)
    ON faceaccess.user_credential TO faceaccess_gate_command_owner;
GRANT SELECT (organization_id,user_id,face_data_id,consent_id,template_revision,template_binding_id,is_active,model_name,
    model_version,encryption_version,embedding_dimension) ON faceaccess.face_data TO faceaccess_gate_command_owner;
GRANT SELECT (organization_id,user_id,consent_id,expires_at,withdrawn_at,granted_at,policy_version,policy_document_hash,purpose)
    ON faceaccess.biometric_consent TO faceaccess_gate_command_owner;
GRANT SELECT (organization_id,user_id,device_id,access_point_id,access_log_id,request_id,result,authentication_method,liveness_result)
    ON faceaccess.access_log TO faceaccess_gate_command_owner;
GRANT SELECT (organization_id,actor_user_id,target_id,action,outcome) ON faceaccess.audit_log TO faceaccess_gate_command_owner;
GRANT INSERT (organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    ON faceaccess.audit_log TO faceaccess_gate_command_owner;

DO $policies$
DECLARE relation regclass;
BEGIN
    FOREACH relation IN ARRAY ARRAY['faceaccess.organization','faceaccess.app_user','faceaccess.access_point',
        'faceaccess.zone','faceaccess.location','faceaccess.device','faceaccess_auth_internal.device_enrollment',
        'faceaccess.permission','faceaccess.access_plan','faceaccess.user_access_plan','faceaccess.user_credential',
        'faceaccess.face_data','faceaccess.biometric_consent','faceaccess.access_log']::regclass[] LOOP
        EXECUTE format('CREATE POLICY step62_read ON %s FOR SELECT TO faceaccess_gate_command_owner USING (true)',relation);
    END LOOP;
END;
$policies$;
CREATE POLICY step62_consent_receipt ON faceaccess.audit_log FOR SELECT TO faceaccess_gate_command_owner
    USING (action IN ('bio52_consent_grant','bio52_consent_renew'));

GRANT SELECT (organization_id,gate_command_id,command_id,access_point_id,device_id,access_log_id,source,command_type,
    reason_code,status,requested_at,expires_at,password_credential_id,face_data_id,biometric_consent_id,face_template_revision),
    INSERT (organization_id,command_id,access_point_id,device_id,access_log_id,source,command_type,reason_code,
        requested_at,expires_at,password_credential_id,face_data_id,biometric_consent_id,face_template_revision),
    UPDATE (status,acknowledged_at,completed_at) ON faceaccess.gate_command TO faceaccess_gate_command_owner;
CREATE POLICY step62_command_read ON faceaccess.gate_command FOR SELECT TO faceaccess_gate_command_owner
    USING (source='AUTOMATIC' AND command_type='OPEN' AND reason_code='ISOLATED_AUTHORIZATION');
CREATE POLICY step62_command_create ON faceaccess.gate_command FOR INSERT TO faceaccess_gate_command_owner
    WITH CHECK (source='AUTOMATIC' AND command_type='OPEN' AND reason_code='ISOLATED_AUTHORIZATION' AND status='PENDING'
        AND access_log_id IS NOT NULL AND requested_by IS NULL AND operator_session_id IS NULL
        AND expires_at<=requested_at+interval '2 seconds' AND acknowledged_at IS NULL AND completed_at IS NULL
        AND ((password_credential_id IS NOT NULL AND face_data_id IS NULL AND biometric_consent_id IS NULL
            AND face_template_revision IS NULL) OR (password_credential_id IS NULL AND face_data_id IS NOT NULL
            AND biometric_consent_id IS NOT NULL AND face_template_revision IS NOT NULL)));
CREATE POLICY step62_command_transition ON faceaccess.gate_command FOR UPDATE TO faceaccess_gate_command_owner
    USING (source='AUTOMATIC' AND command_type='OPEN' AND reason_code='ISOLATED_AUTHORIZATION' AND status='PENDING')
    WITH CHECK (source='AUTOMATIC' AND command_type='OPEN' AND reason_code='ISOLATED_AUTHORIZATION'
        AND status IN ('ACKNOWLEDGED','CANCELLED','EXPIRED'));
CREATE POLICY step62_audit_append ON faceaccess.audit_log FOR INSERT TO faceaccess_gate_command_owner
    WITH CHECK ((actor_type='SYSTEM' AND actor_user_id IS NULL AND ip_address IS NULL AND request_id IS NOT NULL
        AND ((action='step62_command_withheld' AND target_type='access_point' AND outcome='DENIED'
            AND metadata=jsonb_build_object('reason',metadata->>'reason')
            AND metadata->>'reason' IN ('CONTROLLER_UNAVAILABLE','AUTHORIZATION_EXPIRED'))
        OR (action='step62_command_queued' AND target_type='gate_command' AND outcome='SUCCESS' AND metadata='{}'::jsonb)
        OR (action='step62_simulator_ack' AND target_type='gate_command' AND (
            outcome='SUCCESS' AND metadata='{}'::jsonb OR outcome='DENIED'
            AND metadata=jsonb_build_object('reason',metadata->>'reason') AND metadata->>'reason' IN ('EXPIRED','CANCELLED'))))) IS TRUE);
CREATE POLICY step62_audit_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (action NOT IN ('step62_command_queued','step62_command_withheld','step62_simulator_ack')
        OR current_user='faceaccess_gate_command_owner');
CREATE POLICY step62_audit_immutable ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (action NOT IN ('step62_command_queued','step62_command_withheld','step62_simulator_ack'))
    WITH CHECK (action NOT IN ('step62_command_queued','step62_command_withheld','step62_simulator_ack'));
CREATE POLICY step62_audit_keep ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (action NOT IN ('step62_command_queued','step62_command_withheld','step62_simulator_ack'));

-- UTC offset changes are integral seconds. Within a segment, local and UTC time advance equally.
CREATE FUNCTION faceaccess_auth_internal.gate_schedule_end(p_at timestamptz,p_limit timestamptz,p_zone text,p_start time,p_end time)
RETURNS timestamptz LANGUAGE plpgsql STABLE SET search_path=pg_catalog,pg_temp AS $body$
DECLARE cursor_at timestamptz := p_at; tick timestamptz; wall time; local_end timestamptz;
BEGIN
    IF p_start IS NULL AND p_end IS NULL THEN RETURN p_limit; END IF;
    WHILE cursor_at<p_limit LOOP
        IF NOT faceaccess_auth_internal.permission_schedule_matches(cursor_at,p_zone,p_start,p_end) THEN RETURN cursor_at; END IF;
        wall := timezone(p_zone,cursor_at)::time;
        local_end := cursor_at+(p_end-wall)+CASE WHEN wall>=p_end THEN interval '24 hours' ELSE interval '0' END;
        tick := date_trunc('second',cursor_at)+interval '1 second';
        IF local_end<tick THEN RETURN least(local_end,p_limit); END IF;
        cursor_at := tick;
    END LOOP;
    RETURN p_limit;
END;
$body$;

CREATE FUNCTION faceaccess_auth_internal.gate_permission_end(p_org bigint,p_user bigint,p_zone bigint,p_at timestamptz,p_limit timestamptz)
RETURNS timestamptz LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT max(faceaccess_auth_internal.gate_schedule_end(p_at,least(p_limit,p.end_at,t.end_at),l.time_zone,p.start_time,p.end_time))
    FROM faceaccess.permission p JOIN faceaccess.zone z USING (organization_id,zone_id)
    JOIN faceaccess.location l USING (organization_id,location_id)
    LEFT JOIN LATERAL (
        SELECT term.start_at,term.end_at FROM faceaccess.access_plan plan
        JOIN faceaccess.user_access_plan term USING (organization_id,plan_id)
        WHERE plan.organization_id=p_org AND plan.plan_id=p.plan_id AND plan.is_active AND plan.deleted_at IS NULL
            AND term.user_id=p_user AND term.status='ACTIVE' AND term.start_at<=p_at AND (term.end_at IS NULL OR term.end_at>p_at)
    ) t ON p.user_id IS NULL
    WHERE p.organization_id=p_org AND p.zone_id=p_zone
        AND faceaccess_auth_internal.permission_applies(p_org,p_user,p_zone,p_at)
        AND faceaccess_auth_internal.permission_period(p.status,p.start_at,p.end_at,p_at)='CURRENT'
        AND faceaccess_auth_internal.permission_schedule_matches(p_at,l.time_zone,p.start_time,p.end_time)
        AND (p.user_id=p_user OR t.start_at IS NOT NULL);
$body$;

CREATE FUNCTION faceaccess_auth_internal.gate_device_live(p_org bigint,p_point bigint,p_type text)
RETURNS SETOF bigint LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT d.device_id FROM faceaccess.device d
    JOIN faceaccess_auth_internal.device_enrollment e USING (organization_id,device_id,access_point_id)
    WHERE d.organization_id=p_org AND d.access_point_id=p_point AND d.device_type=p_type AND d.is_active AND d.revoked_at IS NULL
        AND e.state='CONSUMED' AND e.fingerprint=d.certificate_fingerprint
        AND faceaccess_auth_internal.device_point_active(p_org,p_point);
$body$;

CREATE FUNCTION faceaccess_auth_internal.gate_proof_end(p_org bigint,p_log bigint,p_password bigint,p_template bigint,
    p_consent bigint,p_revision bigint,p_at timestamptz,p_limit timestamptz)
RETURNS timestamptz LANGUAGE plpgsql STABLE SET search_path=pg_catalog,pg_temp AS $body$
DECLARE decision record; proof_end timestamptz;
BEGIN
    SELECT a.user_id,a.device_id,a.access_point_id,a.authentication_method,a.liveness_result,p.zone_id INTO decision
    FROM faceaccess.access_log a JOIN faceaccess.access_point p USING (organization_id,access_point_id)
    WHERE a.organization_id=p_org AND a.access_log_id=p_log AND a.result='GRANTED';
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF decision.authentication_method='PASSWORD' AND p_template IS NULL AND p_consent IS NULL AND p_revision IS NULL
        AND decision.device_id IN (SELECT faceaccess_auth_internal.gate_device_live(p_org,decision.access_point_id,'TERMINAL')) THEN
        SELECT least(p_limit,c.expires_at) INTO proof_end FROM faceaccess.user_credential c
        WHERE c.organization_id=p_org AND c.user_id=decision.user_id AND c.credential_id=p_password AND c.credential_type='PASSWORD'
            AND c.revoked_at IS NULL AND (c.locked_until IS NULL OR c.locked_until<=p_at);
    ELSIF decision.authentication_method='FACE' AND decision.liveness_result='PASSED' AND p_password IS NULL
        AND decision.device_id IN (SELECT faceaccess_auth_internal.gate_device_live(p_org,decision.access_point_id,'CAMERA')) THEN
        SELECT least(p_limit,c.expires_at) INTO proof_end FROM faceaccess.face_data d
        CROSS JOIN LATERAL faceaccess_auth_internal.bio58_current_consent(p_org,decision.user_id,p_consent,p_at) c
        WHERE d.organization_id=p_org AND d.user_id=decision.user_id AND d.face_data_id=p_template AND d.consent_id=p_consent
            AND d.template_revision=p_revision AND d.is_active AND d.template_binding_id IS NOT NULL
            AND d.encryption_version=1 AND d.model_name='SFace' AND d.model_version='2021dec' AND d.embedding_dimension=128
            AND c.policy_version='isolated-v1' AND c.policy_hash='bcc622641df158720c6ee558e7f232c5caf84072042054777de91c5207f61ed4';
    END IF;
    IF proof_end IS NULL OR proof_end<=p_at THEN RETURN NULL; END IF;
    RETURN faceaccess_auth_internal.gate_permission_end(p_org,decision.user_id,decision.zone_id,p_at,proof_end);
END;
$body$;

CREATE FUNCTION faceaccess_auth_internal.queue_isolated_open(p_org bigint,p_decision uuid,p_deadline timestamptz,
    p_password bigint,p_template bigint,p_consent bigint,p_revision bigint)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET timezone='UTC' AS $body$
DECLARE log_id bigint; point bigint; controller bigint; controllers integer; command_key bigint; command_uuid uuid;
    moment timestamptz; expires timestamptz; reason text;
BEGIN
    IF faceaccess.current_tenant_id() IS DISTINCT FROM p_org THEN RAISE EXCEPTION 'Command context unavailable'; END IF;
    SELECT access_log_id,access_point_id INTO STRICT log_id,point FROM faceaccess.access_log
        WHERE organization_id=p_org AND request_id=p_decision AND result='GRANTED';
    SELECT count(*),min(id) INTO controllers,controller FROM
        (SELECT faceaccess_auth_internal.gate_device_live(p_org,point,'GATE_CONTROLLER') AS id LIMIT 2) eligible;
    moment := clock_timestamp();
    expires := faceaccess_auth_internal.gate_proof_end(p_org,log_id,p_password,p_template,p_consent,p_revision,moment,
        least(p_deadline,moment+interval '2 seconds'));
    IF controllers<>1 OR expires IS NULL OR clock_timestamp()>=expires THEN
        reason := CASE WHEN controllers<>1 THEN 'CONTROLLER_UNAVAILABLE' ELSE 'AUTHORIZATION_EXPIRED' END;
        INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
        VALUES(p_org,'SYSTEM','step62_command_withheld','access_point',point,'DENIED',moment,p_decision,jsonb_build_object('reason',reason));
        RETURN;
    END IF;
    command_uuid := gen_random_uuid();
    INSERT INTO faceaccess.gate_command(organization_id,device_id,access_point_id,access_log_id,command_id,source,command_type,
        reason_code,requested_at,expires_at,password_credential_id,face_data_id,biometric_consent_id,face_template_revision)
    VALUES(p_org,controller,point,log_id,command_uuid,'AUTOMATIC','OPEN','ISOLATED_AUTHORIZATION',moment,expires,p_password,p_template,p_consent,p_revision)
    RETURNING gate_command_id INTO command_key;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'SYSTEM','step62_command_queued','gate_command',command_key,'SUCCESS',moment,p_decision,'{}');
    IF clock_timestamp()>=expires THEN RAISE EXCEPTION 'Command eligibility expired before commit'; END IF;
END;
$body$;

CREATE FUNCTION faceaccess_api.acknowledge_simulated_open(p_org bigint,p_device bigint,p_fingerprint bytea,
    p_cert_until timestamptz,p_command uuid)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='2s' SET statement_timeout='2s' SET timezone='UTC' AS $body$
DECLARE peer jsonb; target record; moment timestamptz; deadline timestamptz; state text;
BEGIN
    IF p_command IS NULL OR p_command='00000000-0000-0000-0000-000000000000' THEN RETURN NULL; END IF;
    peer := faceaccess_api.verify_device(p_org,p_device,p_fingerprint,p_cert_until);
    IF peer->>'device_type' IS DISTINCT FROM 'GATE_CONTROLLER' THEN RETURN NULL; END IF;
    SELECT * INTO target FROM (SELECT gate_command_id,status,expires_at,access_log_id,password_credential_id,
        face_data_id,biometric_consent_id,face_template_revision FROM faceaccess.gate_command
        WHERE organization_id=p_org AND device_id=p_device AND access_point_id=(peer->>'access_point_id')::bigint
            AND command_id=p_command AND reason_code='ISOLATED_AUTHORIZATION' AND source='AUTOMATIC' AND command_type='OPEN') c;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF target.status<>'PENDING' THEN RETURN target.status; END IF;
    moment := clock_timestamp();
    deadline := faceaccess_auth_internal.gate_proof_end(p_org,target.access_log_id,target.password_credential_id,
        target.face_data_id,target.biometric_consent_id,target.face_template_revision,moment,least(target.expires_at,p_cert_until));
    IF moment>=target.expires_at THEN state := 'EXPIRED';
    ELSIF deadline IS NULL OR clock_timestamp()>=deadline THEN state := 'CANCELLED';
    ELSE state := 'ACKNOWLEDGED'; END IF;
    UPDATE faceaccess.gate_command SET status=state,
        acknowledged_at=CASE WHEN state='ACKNOWLEDGED' THEN moment END,
        completed_at=CASE WHEN state<>'ACKNOWLEDGED' THEN moment END
    WHERE organization_id=p_org AND gate_command_id=target.gate_command_id AND status='PENDING';
    IF NOT FOUND THEN RETURN NULL; END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'SYSTEM','step62_simulator_ack','gate_command',target.gate_command_id,
        CASE WHEN state='ACKNOWLEDGED' THEN 'SUCCESS' ELSE 'DENIED' END,moment,p_command,
        CASE WHEN state='ACKNOWLEDGED' THEN '{}'::jsonb ELSE jsonb_build_object('reason',state) END);
    IF state='ACKNOWLEDGED' AND clock_timestamp()>=deadline THEN RAISE EXCEPTION 'Simulator acknowledgement expired'; END IF;
    RETURN state;
END;
$body$;

CREATE FUNCTION faceaccess_auth_internal.clear_gate_terminal_proof()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
    NEW.password_credential_id := NULL;
    NEW.face_data_id := NULL;
    NEW.biometric_consent_id := NULL;
    NEW.face_template_revision := NULL;
    RETURN NEW;
END;
$body$;
CREATE TRIGGER step62_terminal_proof BEFORE UPDATE OF status ON faceaccess.gate_command FOR EACH ROW
    WHEN (OLD.reason_code='ISOLATED_AUTHORIZATION' AND OLD.status IS DISTINCT FROM NEW.status
        AND NEW.status IN ('COMPLETED','FAILED','CANCELLED','EXPIRED'))
    EXECUTE FUNCTION faceaccess_auth_internal.clear_gate_terminal_proof();

-- These existing lifecycle writers already hold the tenant lock. Reuse their transaction and audit.
CREATE FUNCTION faceaccess_auth_internal.cancel_gate_credential()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on AS $body$
BEGIN
    UPDATE faceaccess.gate_command SET status='CANCELLED',completed_at=clock_timestamp()
    WHERE organization_id=NEW.organization_id AND password_credential_id=NEW.credential_id
        AND source='AUTOMATIC' AND command_type='OPEN' AND reason_code='ISOLATED_AUTHORIZATION' AND status='PENDING';
    RETURN NULL;
END;
$body$;
CREATE TRIGGER step62_credential_cancel AFTER UPDATE OF revoked_at,locked_until,expires_at ON faceaccess.user_credential FOR EACH ROW
    WHEN (OLD.revoked_at IS DISTINCT FROM NEW.revoked_at AND NEW.revoked_at IS NOT NULL
        OR OLD.locked_until IS DISTINCT FROM NEW.locked_until AND NEW.locked_until IS NOT NULL
        OR NEW.expires_at IS NOT NULL AND (OLD.expires_at IS NULL OR NEW.expires_at<OLD.expires_at))
    EXECUTE FUNCTION faceaccess_auth_internal.cancel_gate_credential();

CREATE FUNCTION faceaccess_auth_internal.cancel_gate_subscription()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on AS $body$
BEGIN
    UPDATE faceaccess.gate_command g SET status='CANCELLED',completed_at=clock_timestamp()
    FROM faceaccess.access_log a,faceaccess.access_point ap
    WHERE g.organization_id=NEW.organization_id AND g.source='AUTOMATIC' AND g.command_type='OPEN'
        AND g.reason_code='ISOLATED_AUTHORIZATION' AND g.status='PENDING' AND g.requested_at>=OLD.start_at
        AND (OLD.end_at IS NULL OR g.requested_at<OLD.end_at)
        AND a.organization_id=g.organization_id AND a.access_log_id=g.access_log_id AND a.user_id=NEW.user_id
        AND ap.organization_id=g.organization_id AND ap.access_point_id=g.access_point_id
        AND EXISTS (SELECT FROM faceaccess.permission p WHERE p.organization_id=g.organization_id
            AND p.plan_id=NEW.plan_id AND p.zone_id=ap.zone_id AND p.status='ACTIVE' AND p.start_at<=g.requested_at
            AND (p.end_at IS NULL OR p.end_at>g.requested_at));
    RETURN NULL;
END;
$body$;
CREATE TRIGGER step62_subscription_cancel AFTER UPDATE OF status,end_at ON faceaccess.user_access_plan FOR EACH ROW
    WHEN (OLD.status='ACTIVE' AND (NEW.status<>'ACTIVE'
        OR NEW.end_at IS NOT NULL AND (OLD.end_at IS NULL OR NEW.end_at<OLD.end_at)))
    EXECUTE FUNCTION faceaccess_auth_internal.cancel_gate_subscription();

REVOKE ALL ON FUNCTION faceaccess_auth_internal.gate_schedule_end(timestamptz,timestamptz,text,time,time),
    faceaccess_auth_internal.gate_permission_end(bigint,bigint,bigint,timestamptz,timestamptz),
    faceaccess_auth_internal.gate_device_live(bigint,bigint,text),
    faceaccess_auth_internal.gate_proof_end(bigint,bigint,bigint,bigint,bigint,bigint,timestamptz,timestamptz),
    faceaccess_auth_internal.queue_isolated_open(bigint,uuid,timestamptz,bigint,bigint,bigint,bigint),
    faceaccess_auth_internal.cancel_gate_credential(),faceaccess_auth_internal.cancel_gate_subscription(),
    faceaccess_auth_internal.clear_gate_terminal_proof(),
    faceaccess_api.acknowledge_simulated_open(bigint,bigint,bytea,timestamptz,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.gate_schedule_end(timestamptz,timestamptz,text,time,time),
    faceaccess_auth_internal.gate_permission_end(bigint,bigint,bigint,timestamptz,timestamptz),
    faceaccess_auth_internal.gate_device_live(bigint,bigint,text),
    faceaccess_auth_internal.gate_proof_end(bigint,bigint,bigint,bigint,bigint,bigint,timestamptz,timestamptz)
    TO faceaccess_gate_command_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.queue_isolated_open(bigint,uuid,timestamptz,bigint,bigint,bigint,bigint)
    TO faceaccess_access_decision_owner,faceaccess_biometric_authorization_owner;
GRANT EXECUTE ON FUNCTION faceaccess_api.acknowledge_simulated_open(bigint,bigint,bytea,timestamptz,uuid) TO faceaccess_gate_simulator;
GRANT CREATE ON SCHEMA faceaccess_api,faceaccess_auth_internal TO faceaccess_gate_command_owner;
ALTER FUNCTION faceaccess_auth_internal.queue_isolated_open(bigint,uuid,timestamptz,bigint,bigint,bigint,bigint)
    OWNER TO faceaccess_gate_command_owner;
ALTER FUNCTION faceaccess_auth_internal.cancel_gate_credential() OWNER TO faceaccess_gate_command_owner;
ALTER FUNCTION faceaccess_auth_internal.cancel_gate_subscription() OWNER TO faceaccess_gate_command_owner;
ALTER FUNCTION faceaccess_api.acknowledge_simulated_open(bigint,bigint,bytea,timestamptz,uuid) OWNER TO faceaccess_gate_command_owner;
REVOKE CREATE ON SCHEMA faceaccess_api,faceaccess_auth_internal FROM faceaccess_gate_command_owner;

-- Share verified decision transactions between the existing and isolated entry points.

CREATE FUNCTION faceaccess_auth_internal.authorize_terminal_access_internal(p_org bigint,p_device bigint,p_fingerprint bytea,
    p_certificate_until timestamptz,p_attempt uuid,p_request uuid,p_queue boolean)
RETURNS jsonb LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
    claim jsonb; uid bigint; point bigint; zone bigint; location_zone text;
    decision_at timestamptz; final_at timestamptz; deadline timestamptz;
    decision_id uuid; result text := 'DENIED'; reason text;
BEGIN
    IF (p_org>0 AND p_device>0 AND octet_length(p_fingerprint)=32 AND isfinite(p_certificate_until)
        AND p_attempt<>'00000000-0000-0000-0000-000000000000'
        AND p_request<>'00000000-0000-0000-0000-000000000000') IS NOT TRUE THEN RETURN NULL; END IF;
    claim:=faceaccess_auth_internal.claim_terminal_password(p_org,p_device,p_fingerprint,p_certificate_until,p_attempt,NULL,p_request);
    IF claim IS NULL THEN RETURN NULL; END IF;
    uid:=(claim->>'user_id')::bigint;
    point:=(claim->>'access_point_id')::bigint;
    decision_at:=(claim->>'decision_at')::timestamptz;
    deadline:=(claim->>'proof_expires_at')::timestamptz;
    SELECT ap.zone_id,l.time_zone INTO zone,location_zone
    FROM faceaccess.access_point ap JOIN faceaccess.zone z USING(organization_id,zone_id)
    JOIN faceaccess.location l USING(organization_id,location_id)
    WHERE ap.organization_id=p_org AND ap.access_point_id=point AND ap.is_active AND z.is_active AND l.is_active;
    IF NOT FOUND THEN RAISE EXCEPTION 'Verified access point unavailable'; END IF;

    decision_id:=gen_random_uuid();
    IF NOT faceaccess_auth_internal.permission_zone_valid(location_zone) THEN
        reason:='INVALID_LOCATION_TIME_ZONE';
    ELSE
        IF faceaccess_auth_internal.permission_applies(p_org,uid,zone,decision_at) THEN
            result:='GRANTED';
            reason:='EFFECTIVE_PERMISSION';
        ELSE
            reason:='NO_EFFECTIVE_PERMISSION';
        END IF;
        INSERT INTO faceaccess.access_log(organization_id,user_id,device_id,access_point_id,request_id,occurred_at,recorded_at,
            location_time_zone,result,reason_code,authentication_method,liveness_result)
        VALUES(p_org,uid,p_device,point,decision_id,decision_at,clock_timestamp(),
            location_zone,result,reason,'PASSWORD','NOT_APPLICABLE');
    END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'DEVICE','step54_access_decision','access_point',point,
        CASE WHEN result='GRANTED' THEN 'SUCCESS' ELSE 'DENIED' END,decision_at,decision_id,
        jsonb_build_object('terminal_id',p_device,'proof_attempt',p_attempt,'reason',reason));

    IF result='GRANTED' THEN
        final_at:=clock_timestamp();
        IF final_at>=deadline OR NOT faceaccess_auth_internal.permission_applies(p_org,uid,zone,final_at)
            THEN RAISE EXCEPTION 'Entry eligibility expired during authorization'; END IF;
    END IF;

    IF p_queue AND result='GRANTED' THEN
        PERFORM faceaccess_auth_internal.queue_isolated_open(p_org,decision_id,deadline,(claim->>'credential_id')::bigint,NULL,NULL,NULL);
    END IF;
    RETURN jsonb_build_object('result',result,'decision_id',decision_id);
END;
$body$;
REVOKE ALL ON FUNCTION faceaccess_auth_internal.authorize_terminal_access_internal(bigint,bigint,bytea,timestamptz,uuid,uuid,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.authorize_terminal_access_internal(bigint,bigint,bytea,timestamptz,uuid,uuid,boolean) TO faceaccess_access_decision_owner;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_access_decision_owner;
SET LOCAL ROLE faceaccess_access_decision_owner;

CREATE OR REPLACE FUNCTION faceaccess_api.authorize_terminal_access(p_org bigint,p_device bigint,p_fingerprint bytea,
    p_certificate_until timestamptz,p_attempt uuid,p_request uuid)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
    SELECT faceaccess_auth_internal.authorize_terminal_access_internal(p_org,p_device,p_fingerprint,p_certificate_until,p_attempt,p_request,false);
$body$;

CREATE OR REPLACE FUNCTION faceaccess_api.authorize_terminal_access_with_simulated_command(p_org bigint,p_device bigint,p_fingerprint bytea,
    p_certificate_until timestamptz,p_attempt uuid,p_request uuid)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
    SELECT faceaccess_auth_internal.authorize_terminal_access_internal(p_org,p_device,p_fingerprint,p_certificate_until,p_attempt,p_request,true);
$body$;

REVOKE ALL ON FUNCTION faceaccess_api.authorize_terminal_access_with_simulated_command(bigint,bigint,bytea,timestamptz,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.authorize_terminal_access_with_simulated_command(bigint,bigint,bytea,timestamptz,uuid,uuid) TO faceaccess_access_decision;
SET LOCAL ROLE faceaccess_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_access_decision_owner;
CREATE FUNCTION faceaccess_auth_internal.authorize_facial_access_internal(p_org bigint,p_device bigint,p_fingerprint bytea,
    p_cert_until timestamptz,p_expires_at timestamptz,p_attempt uuid,p_point bigint,p_snapshot text,
    p_user bigint,p_template bigint,p_revision bigint,p_consent bigint,p_queue boolean)
RETURNS jsonb LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
    current_snapshot jsonb; decision_at timestamptz; final_at timestamptz; deadline timestamptz;
    zone bigint; location_zone text; decision_id uuid; result text := 'DENIED'; reason text := 'NO_EFFECTIVE_PERMISSION';
BEGIN
    IF (p_org>0 AND p_device>0 AND octet_length(p_fingerprint)=32 AND isfinite(p_cert_until) AND isfinite(p_expires_at)
        AND clock_timestamp()<p_expires_at AND p_expires_at<=clock_timestamp()+interval '5 seconds'
        AND p_attempt<>'00000000-0000-0000-0000-000000000000' AND p_point>0 AND octet_length(p_snapshot)=64
        AND p_snapshot ~ '^[a-f0-9]{64}$' AND p_user>0 AND p_template>0 AND p_revision>0 AND p_consent>0) IS NOT TRUE
        THEN RETURN NULL; END IF;

    current_snapshot := faceaccess_auth_internal.recognition_access_snapshot(
        p_org,p_device,p_fingerprint,p_cert_until,p_point,p_template);
    IF current_snapshot->>'snapshot' IS DISTINCT FROM p_snapshot
        OR current_snapshot->'winner' IS DISTINCT FROM jsonb_build_array(p_user,p_consent,p_revision)
        THEN RETURN NULL; END IF;
    deadline := least(p_expires_at,(current_snapshot->>'expires_at')::timestamptz);
    SELECT ap.zone_id,l.time_zone INTO zone,location_zone
    FROM faceaccess.access_point ap JOIN faceaccess.zone z USING (organization_id,zone_id)
    JOIN faceaccess.location l USING (organization_id,location_id)
    WHERE ap.organization_id=p_org AND ap.access_point_id=p_point AND ap.is_active AND z.is_active AND l.is_active;
    IF NOT FOUND OR NOT faceaccess_auth_internal.permission_zone_valid(location_zone) THEN RETURN NULL; END IF;

    decision_at := clock_timestamp();
    IF decision_at>=deadline THEN RETURN NULL; END IF;
    IF faceaccess_auth_internal.permission_applies(p_org,p_user,zone,decision_at) THEN
        result := 'GRANTED';
        reason := 'EFFECTIVE_PERMISSION';
    END IF;
    decision_id := gen_random_uuid();
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'DEVICE','step61_biometric_access_decision','access_point',p_point,
        CASE WHEN result='GRANTED' THEN 'SUCCESS' ELSE 'DENIED' END,decision_at,decision_id,
        jsonb_build_object('camera_id',p_device,'attempt_id',p_attempt,'reason',reason))
    ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RETURN NULL; END IF;
    INSERT INTO faceaccess.access_log(organization_id,user_id,device_id,access_point_id,request_id,occurred_at,recorded_at,
        location_time_zone,result,reason_code,authentication_method,liveness_result)
    VALUES(p_org,p_user,p_device,p_point,decision_id,decision_at,clock_timestamp(),location_zone,result,reason,'FACE','PASSED');

    final_at := clock_timestamp();
    IF final_at>=deadline OR (result='GRANTED' AND NOT faceaccess_auth_internal.permission_applies(p_org,p_user,zone,final_at))
        THEN RAISE EXCEPTION 'Biometric access eligibility expired'; END IF;

    IF p_queue AND result='GRANTED' THEN
        PERFORM faceaccess_auth_internal.queue_isolated_open(p_org,decision_id,deadline,NULL,p_template,p_consent,p_revision);
    END IF;
    RETURN jsonb_build_object('result',result,'decision_id',decision_id);
END;
$body$;
REVOKE ALL ON FUNCTION faceaccess_auth_internal.authorize_facial_access_internal(bigint,bigint,bytea,timestamptz,timestamptz,uuid,bigint,text,bigint,bigint,bigint,bigint,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.authorize_facial_access_internal(bigint,bigint,bytea,timestamptz,timestamptz,uuid,bigint,text,bigint,bigint,bigint,bigint,boolean) TO faceaccess_biometric_authorization_owner;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_biometric_authorization_owner;
SET LOCAL ROLE faceaccess_biometric_authorization_owner;

CREATE OR REPLACE FUNCTION faceaccess_api.authorize_facial_access(p_org bigint,p_device bigint,p_fingerprint bytea,
    p_cert_until timestamptz,p_expires_at timestamptz,p_attempt uuid,p_point bigint,p_snapshot text,
    p_user bigint,p_template bigint,p_revision bigint,p_consent bigint)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
    SELECT faceaccess_auth_internal.authorize_facial_access_internal(p_org,p_device,p_fingerprint,p_cert_until,p_expires_at,p_attempt,p_point,p_snapshot,p_user,p_template,p_revision,p_consent,false);
$body$;

CREATE OR REPLACE FUNCTION faceaccess_api.authorize_facial_access_with_simulated_command(p_org bigint,p_device bigint,p_fingerprint bytea,
    p_cert_until timestamptz,p_expires_at timestamptz,p_attempt uuid,p_point bigint,p_snapshot text,
    p_user bigint,p_template bigint,p_revision bigint,p_consent bigint)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
    SELECT faceaccess_auth_internal.authorize_facial_access_internal(p_org,p_device,p_fingerprint,p_cert_until,p_expires_at,p_attempt,p_point,p_snapshot,p_user,p_template,p_revision,p_consent,true);
$body$;

REVOKE ALL ON FUNCTION faceaccess_api.authorize_facial_access_with_simulated_command(bigint,bigint,bytea,timestamptz,timestamptz,uuid,bigint,text,bigint,bigint,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.authorize_facial_access_with_simulated_command(bigint,bigint,bytea,timestamptz,timestamptz,uuid,bigint,text,bigint,bigint,bigint,bigint) TO faceaccess_biometric_authorization;
SET LOCAL ROLE faceaccess_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_biometric_authorization_owner;
