-- Step 63. Manual commands under the same tenant lock, with simulator acknowledgement only.
GRANT USAGE ON SCHEMA faceaccess,faceaccess_api,faceaccess_auth_internal TO faceaccess_manual_gate_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_manual_gate,faceaccess_manual_gate_simulator;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess.set_tenant_context(bigint),
    faceaccess_auth_internal.enter_activation(bigint,uuid),
    faceaccess_auth_internal.valid_activation_audit(text,jsonb) TO faceaccess_manual_gate_owner;
SET LOCAL ROLE faceaccess_login_session_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.role_admin_live(bigint,bigint,bigint,bigint) TO faceaccess_manual_gate_owner;
SET LOCAL ROLE faceaccess_device_identity_owner;
GRANT EXECUTE ON FUNCTION faceaccess_api.verify_device(bigint,bigint,bytea,timestamptz) TO faceaccess_manual_gate_owner;
SET LOCAL ROLE faceaccess_owner;

CREATE FUNCTION faceaccess_auth_internal.manual_gate_controller(p_org bigint,p_point bigint)
RETURNS bigint LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on AS $body$
    SELECT CASE WHEN count(*)=1 THEN min(id) END
    FROM (SELECT faceaccess_auth_internal.gate_device_live(p_org,p_point,'GATE_CONTROLLER') AS id LIMIT 2) eligible;
$body$;
REVOKE ALL ON FUNCTION faceaccess_auth_internal.manual_gate_controller(bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.manual_gate_controller(bigint,bigint) TO faceaccess_manual_gate_owner;
GRANT CREATE ON SCHEMA faceaccess_auth_internal TO faceaccess_gate_command_owner;
ALTER FUNCTION faceaccess_auth_internal.manual_gate_controller(bigint,bigint) OWNER TO faceaccess_gate_command_owner;
REVOKE CREATE ON SCHEMA faceaccess_auth_internal FROM faceaccess_gate_command_owner;

CREATE FUNCTION faceaccess_auth_internal.manual_gate_reason(p_operation text,p_reason text)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT (CASE p_operation
        WHEN 'OPEN' THEN p_reason IN ('AUTHORIZED_VISITOR','SERVICE_ACCESS')
        WHEN 'CLOSE' THEN p_reason IN ('SECURE_AREA','END_OF_SERVICE')
        WHEN 'STOP' THEN p_reason IN ('UNEXPECTED_MOVEMENT','OPERATOR_SAFETY_CHECK') END) IS TRUE;
$body$;
REVOKE ALL ON FUNCTION faceaccess_auth_internal.manual_gate_reason(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.manual_gate_reason(text,text) TO faceaccess_manual_gate_owner;

GRANT SELECT (organization_id,session_id,user_id,expires_at,idle_expires_at)
    ON faceaccess.auth_session TO faceaccess_manual_gate_owner;
CREATE POLICY step63_session_projection ON faceaccess.auth_session FOR SELECT TO faceaccess_manual_gate_owner USING (true);

GRANT SELECT (organization_id,gate_command_id,command_id,access_point_id,device_id,source,command_type,reason_code,
        requested_by,operator_session_id,status,requested_at,expires_at),
    INSERT (organization_id,command_id,access_point_id,device_id,source,command_type,reason_code,requested_by,
        operator_session_id,requested_at,expires_at),
    UPDATE (status,acknowledged_at,completed_at) ON faceaccess.gate_command TO faceaccess_manual_gate_owner;
CREATE POLICY step63_manual_read ON faceaccess.gate_command FOR SELECT TO faceaccess_manual_gate_owner
    USING (source='MANUAL' AND faceaccess_auth_internal.manual_gate_reason(command_type,reason_code));
CREATE POLICY step63_manual_create ON faceaccess.gate_command FOR INSERT TO faceaccess_manual_gate_owner
    WITH CHECK (source='MANUAL' AND faceaccess_auth_internal.manual_gate_reason(command_type,reason_code)
        AND status='PENDING' AND requested_by IS NOT NULL AND operator_session_id IS NOT NULL AND access_log_id IS NULL
        AND face_data_id IS NULL AND biometric_consent_id IS NULL AND face_template_revision IS NULL AND password_credential_id IS NULL
        AND expires_at<=requested_at+interval '2 seconds' AND acknowledged_at IS NULL AND completed_at IS NULL);
CREATE POLICY step63_manual_transition ON faceaccess.gate_command FOR UPDATE TO faceaccess_manual_gate_owner
    USING (source='MANUAL' AND faceaccess_auth_internal.manual_gate_reason(command_type,reason_code) AND status='PENDING')
    WITH CHECK (source='MANUAL' AND faceaccess_auth_internal.manual_gate_reason(command_type,reason_code)
        AND status IN ('ACKNOWLEDGED','CANCELLED','EXPIRED'));

GRANT SELECT (organization_id,actor_user_id,action,target_id,request_id,metadata),
    INSERT (organization_id,actor_user_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    ON faceaccess.audit_log TO faceaccess_manual_gate_owner;
CREATE POLICY step63_receipt_read ON faceaccess.audit_log FOR SELECT TO faceaccess_manual_gate_owner
    USING (action='step63_manual_queued');
CREATE POLICY step63_audit_append ON faceaccess.audit_log FOR INSERT TO faceaccess_manual_gate_owner
    WITH CHECK ((target_type='gate_command' AND target_id>0 AND request_id IS NOT NULL AND ip_address IS NULL AND (
        action='step63_manual_queued' AND actor_type='USER' AND actor_user_id IS NOT NULL AND outcome='SUCCESS'
        AND metadata - ARRAY['session_id','jwt_exp','point_id','controller_id','operation','reason']='{}'::jsonb
        AND metadata->>'session_id' ~ '^[1-9][0-9]{0,18}$' AND jsonb_typeof(metadata->'session_id')='number'
        AND metadata->>'jwt_exp' ~ '^[1-9][0-9]{0,11}$' AND jsonb_typeof(metadata->'jwt_exp')='number'
        AND metadata->>'point_id' ~ '^[1-9][0-9]{0,18}$' AND jsonb_typeof(metadata->'point_id')='number'
        AND metadata->>'controller_id' ~ '^[1-9][0-9]{0,18}$' AND jsonb_typeof(metadata->'controller_id')='number'
        AND faceaccess_auth_internal.manual_gate_reason(metadata->>'operation',metadata->>'reason')
        OR action='step63_manual_ack' AND actor_type='SYSTEM' AND actor_user_id IS NULL
        AND (outcome='SUCCESS' AND metadata='{}'::jsonb OR outcome='DENIED'
             AND metadata=jsonb_build_object('reason',metadata->>'reason') AND metadata->>'reason' IN ('CANCELLED','EXPIRED')))) IS TRUE);
CREATE POLICY step63_audit_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (action NOT IN ('step63_manual_queued','step63_manual_ack') OR current_user='faceaccess_manual_gate_owner');
CREATE POLICY step63_audit_immutable ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (action NOT IN ('step63_manual_queued','step63_manual_ack'))
    WITH CHECK (action NOT IN ('step63_manual_queued','step63_manual_ack'));
CREATE POLICY step63_audit_keep ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (action NOT IN ('step63_manual_queued','step63_manual_ack'));
CREATE UNIQUE INDEX step63_request_once ON faceaccess.audit_log(organization_id,request_id)
    WHERE action='step63_manual_queued';
CREATE UNIQUE INDEX step63_command_receipt ON faceaccess.audit_log(organization_id,target_id)
    WHERE action='step63_manual_queued';
CREATE UNIQUE INDEX step63_ack_once ON faceaccess.audit_log(organization_id,request_id)
    WHERE action='step63_manual_ack';

CREATE FUNCTION faceaccess_auth_internal.manual_operator_until(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint)
RETURNS timestamptz LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT least(to_timestamp(p_exp),s.expires_at,s.idle_expires_at,a.verified_at+interval '5 minutes')
    FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp) a
    JOIN faceaccess.auth_session s ON s.organization_id=p_org AND s.session_id=p_sid AND s.user_id=p_actor
    WHERE 'manual_gate_control'=ANY(a.capabilities) AND clock_timestamp()<a.verified_at+interval '5 minutes';
$body$;
REVOKE ALL ON FUNCTION faceaccess_auth_internal.manual_operator_until(bigint,bigint,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.manual_operator_until(bigint,bigint,bigint,bigint) TO faceaccess_manual_gate_owner;

CREATE FUNCTION faceaccess_api.admin_manual_gate_command(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,
    p_request uuid,p_point bigint,p_operation text,p_reason text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='2s' SET timezone='UTC' AS $body$
DECLARE operator_until timestamptz; moment timestamptz; deadline timestamptz; controller bigint;
    command_key bigint; command_uuid uuid; prior record;
BEGIN
    IF (p_org>0 AND p_sid>0 AND p_actor>0 AND p_exp BETWEEN 1 AND 253402300799 AND p_point>0
        AND p_request<>'00000000-0000-0000-0000-000000000000'
        AND faceaccess_auth_internal.manual_gate_reason(p_operation,p_reason)) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_request);
    operator_until := faceaccess_auth_internal.manual_operator_until(p_org,p_sid,p_actor,p_exp);
    IF operator_until IS NULL OR clock_timestamp()>=operator_until THEN RETURN NULL; END IF;

    SELECT a.actor_user_id,a.metadata,g.command_id,g.status,g.expires_at INTO prior
    FROM faceaccess.audit_log a LEFT JOIN faceaccess.gate_command g
        ON g.organization_id=a.organization_id AND g.gate_command_id=a.target_id
    WHERE a.organization_id=p_org AND a.action='step63_manual_queued' AND a.request_id=p_request;
    IF FOUND THEN
        IF prior.actor_user_id IS DISTINCT FROM p_actor OR prior.command_id IS NULL
            OR prior.metadata->>'session_id' IS DISTINCT FROM p_sid::text
            OR prior.metadata->>'point_id' IS DISTINCT FROM p_point::text
            OR prior.metadata->>'operation' IS DISTINCT FROM p_operation
            OR prior.metadata->>'reason' IS DISTINCT FROM p_reason THEN RETURN NULL; END IF;
        IF clock_timestamp()>=operator_until THEN RETURN NULL; END IF;
        RETURN jsonb_build_object('command_id',prior.command_id,'expires_at',prior.expires_at,'status',
            CASE WHEN prior.status='PENDING' AND clock_timestamp()>=prior.expires_at THEN 'EXPIRED' ELSE prior.status END);
    END IF;

    controller := faceaccess_auth_internal.manual_gate_controller(p_org,p_point);
    moment := clock_timestamp();
    deadline := least(moment+interval '2 seconds',operator_until);
    IF controller IS NULL OR moment>=deadline THEN RETURN NULL; END IF;
    command_uuid := gen_random_uuid();
    INSERT INTO faceaccess.gate_command(organization_id,command_id,access_point_id,device_id,source,command_type,reason_code,
        requested_by,operator_session_id,requested_at,expires_at)
    VALUES(p_org,command_uuid,p_point,controller,'MANUAL',p_operation,p_reason,p_actor,p_sid,moment,deadline)
    RETURNING gate_command_id INTO command_key;
    INSERT INTO faceaccess.audit_log(organization_id,actor_user_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,p_actor,'USER','step63_manual_queued','gate_command',command_key,'SUCCESS',moment,p_request,
        jsonb_build_object('session_id',p_sid,'jwt_exp',p_exp,'point_id',p_point,'controller_id',controller,
                           'operation',p_operation,'reason',p_reason));
    operator_until := faceaccess_auth_internal.manual_operator_until(p_org,p_sid,p_actor,p_exp);
    IF operator_until IS NULL OR clock_timestamp()>=least(deadline,operator_until) THEN
        RAISE EXCEPTION 'Manual command eligibility expired';
    END IF;
    RETURN jsonb_build_object('command_id',command_uuid,'status','PENDING','expires_at',deadline);
END;
$body$;

CREATE FUNCTION faceaccess_api.acknowledge_simulated_manual(p_org bigint,p_device bigint,p_fingerprint bytea,
    p_cert_until timestamptz,p_command uuid)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='2s' SET timezone='UTC' AS $body$
DECLARE peer jsonb; target record; moment timestamptz; operator_until timestamptz; deadline timestamptz; next_state text;
BEGIN
    IF p_command IS NULL OR p_command='00000000-0000-0000-0000-000000000000' THEN RETURN NULL; END IF;
    peer := faceaccess_api.verify_device(p_org,p_device,p_fingerprint,p_cert_until);
    IF peer->>'device_type' IS DISTINCT FROM 'GATE_CONTROLLER' THEN RETURN NULL; END IF;
    SELECT g.gate_command_id,g.access_point_id,g.status,g.expires_at,g.requested_by,g.operator_session_id,a.metadata
        INTO target FROM faceaccess.gate_command g JOIN faceaccess.audit_log a
        ON a.organization_id=g.organization_id AND a.target_id=g.gate_command_id AND a.action='step63_manual_queued'
    WHERE g.organization_id=p_org AND g.device_id=p_device AND g.access_point_id=(peer->>'access_point_id')::bigint
        AND g.command_id=p_command AND g.source='MANUAL';
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF target.status<>'PENDING' THEN RETURN target.status; END IF;
    operator_until := faceaccess_auth_internal.manual_operator_until(p_org,target.operator_session_id,target.requested_by,
        (target.metadata->>'jwt_exp')::bigint);
    moment := clock_timestamp();
    deadline := least(target.expires_at,p_cert_until,operator_until);
    IF moment>=target.expires_at THEN next_state := 'EXPIRED';
    ELSIF operator_until IS NULL OR moment>=deadline
        OR faceaccess_auth_internal.manual_gate_controller(p_org,target.access_point_id) IS DISTINCT FROM p_device
        OR target.metadata->>'session_id' IS DISTINCT FROM target.operator_session_id::text THEN next_state := 'CANCELLED';
    ELSE next_state := 'ACKNOWLEDGED'; END IF;

    UPDATE faceaccess.gate_command SET status=next_state,
        acknowledged_at=CASE WHEN next_state='ACKNOWLEDGED' THEN moment END,
        completed_at=CASE WHEN next_state<>'ACKNOWLEDGED' THEN moment END
    WHERE organization_id=p_org AND gate_command_id=target.gate_command_id AND status='PENDING';
    IF NOT FOUND THEN RETURN NULL; END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'SYSTEM','step63_manual_ack','gate_command',target.gate_command_id,
        CASE WHEN next_state='ACKNOWLEDGED' THEN 'SUCCESS' ELSE 'DENIED' END,moment,p_command,
        CASE WHEN next_state='ACKNOWLEDGED' THEN '{}'::jsonb ELSE jsonb_build_object('reason',next_state) END);
    IF next_state='ACKNOWLEDGED' THEN
        operator_until := faceaccess_auth_internal.manual_operator_until(p_org,target.operator_session_id,target.requested_by,
            (target.metadata->>'jwt_exp')::bigint);
        IF operator_until IS NULL OR clock_timestamp()>=least(deadline,operator_until) THEN
            RAISE EXCEPTION 'Manual acknowledgement expired';
        END IF;
    END IF;
    RETURN next_state;
END;
$body$;

CREATE FUNCTION faceaccess_auth_internal.clear_manual_terminal_session()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
    NEW.operator_session_id := NULL;
    RETURN NEW;
END;
$body$;
CREATE TRIGGER step63_terminal_session BEFORE UPDATE OF status ON faceaccess.gate_command FOR EACH ROW
    WHEN (OLD.source='MANUAL' AND OLD.operator_session_id IS NOT NULL AND OLD.status IS DISTINCT FROM NEW.status
          AND NEW.status IN ('CANCELLED','EXPIRED','FAILED','COMPLETED'))
    EXECUTE FUNCTION faceaccess_auth_internal.clear_manual_terminal_session();

-- Existing logout, role/capability and account lifecycle routines revoke the session under the tenant lock.
CREATE FUNCTION faceaccess_auth_internal.cancel_manual_revoked_session()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on AS $body$
BEGIN
    UPDATE faceaccess.gate_command SET status='CANCELLED',completed_at=clock_timestamp()
    WHERE organization_id=NEW.organization_id AND requested_by=NEW.user_id AND operator_session_id=NEW.session_id
        AND source='MANUAL' AND faceaccess_auth_internal.manual_gate_reason(command_type,reason_code) AND status='PENDING';
    RETURN NULL;
END;
$body$;
CREATE TRIGGER step63_cancel_session AFTER UPDATE OF revoked_at ON faceaccess.auth_session FOR EACH ROW
    WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
    EXECUTE FUNCTION faceaccess_auth_internal.cancel_manual_revoked_session();

REVOKE ALL ON FUNCTION faceaccess_auth_internal.clear_manual_terminal_session(),faceaccess_auth_internal.cancel_manual_revoked_session(),
    faceaccess_api.admin_manual_gate_command(bigint,bigint,bigint,bigint,uuid,bigint,text,text),
    faceaccess_api.acknowledge_simulated_manual(bigint,bigint,bytea,timestamptz,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.admin_manual_gate_command(bigint,bigint,bigint,bigint,uuid,bigint,text,text)
    TO faceaccess_manual_gate;
GRANT EXECUTE ON FUNCTION faceaccess_api.acknowledge_simulated_manual(bigint,bigint,bytea,timestamptz,uuid)
    TO faceaccess_manual_gate_simulator;
GRANT CREATE ON SCHEMA faceaccess_api,faceaccess_auth_internal TO faceaccess_manual_gate_owner;
ALTER FUNCTION faceaccess_api.admin_manual_gate_command(bigint,bigint,bigint,bigint,uuid,bigint,text,text)
    OWNER TO faceaccess_manual_gate_owner;
ALTER FUNCTION faceaccess_api.acknowledge_simulated_manual(bigint,bigint,bytea,timestamptz,uuid)
    OWNER TO faceaccess_manual_gate_owner;
ALTER FUNCTION faceaccess_auth_internal.cancel_manual_revoked_session() OWNER TO faceaccess_manual_gate_owner;
REVOKE CREATE ON SCHEMA faceaccess_api,faceaccess_auth_internal FROM faceaccess_manual_gate_owner;
