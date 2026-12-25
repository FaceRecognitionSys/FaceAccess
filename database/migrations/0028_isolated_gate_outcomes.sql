-- Step 64. No hardware or notification transport is attached to these routines.
ALTER TABLE faceaccess.gate_event ADD COLUMN provenance text NOT NULL DEFAULT 'UNSPECIFIED'
    CHECK (provenance IN ('UNSPECIFIED','SIMULATED'));
ALTER TABLE faceaccess.gate_event DROP CONSTRAINT gate_event_type,
    ADD CONSTRAINT gate_event_type CHECK (event_type IN ('GATE_OPENED','GATE_CLOSED','GATE_STOPPED','OBSTACLE_DETECTED',
        'PASSAGE_DETECTED','GATE_FAULT','DEVICE_OFFLINE','DEVICE_ONLINE','EMERGENCY_EGRESS'));
CREATE POLICY step64_provenance_reserved ON faceaccess.gate_event AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (provenance<>'SIMULATED' OR current_user='faceaccess_gate_outcome_owner');
CREATE POLICY step64_provenance_update ON faceaccess.gate_event AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (provenance<>'SIMULATED') WITH CHECK (provenance<>'SIMULATED');

GRANT USAGE ON SCHEMA faceaccess,faceaccess_api,faceaccess_auth_internal TO faceaccess_gate_outcome_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_gate_outcome;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess_auth_internal.valid_activation_audit(text,jsonb)
    TO faceaccess_gate_outcome_owner;
SET LOCAL ROLE faceaccess_device_identity_owner;
GRANT EXECUTE ON FUNCTION faceaccess_api.verify_device(bigint,bigint,bytea,timestamptz) TO faceaccess_gate_outcome_owner;
SET LOCAL ROLE faceaccess_owner;
GRANT SELECT (organization_id,gate_command_id,command_id,access_point_id,device_id,command_type,source,status,
    acknowledged_at,expires_at), UPDATE (status,completed_at) ON faceaccess.gate_command TO faceaccess_gate_outcome_owner;
CREATE POLICY step64_command_read ON faceaccess.gate_command FOR SELECT TO faceaccess_gate_outcome_owner
    USING (status IN ('ACKNOWLEDGED','COMPLETED','FAILED'));
CREATE POLICY step64_command_finish ON faceaccess.gate_command FOR UPDATE TO faceaccess_gate_outcome_owner
    USING (status='ACKNOWLEDGED') WITH CHECK (status IN ('COMPLETED','FAILED'));
GRANT SELECT (organization_id,action,target_id,request_id,occurred_at,outcome,metadata),
    INSERT (organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    ON faceaccess.audit_log TO faceaccess_gate_outcome_owner;
CREATE POLICY step64_audit_read ON faceaccess.audit_log FOR SELECT TO faceaccess_gate_outcome_owner
    USING (action IN ('step62_simulator_ack','step63_manual_ack','step64_simulation_start','step64_simulation_result'));
CREATE POLICY step64_audit_append ON faceaccess.audit_log FOR INSERT TO faceaccess_gate_outcome_owner WITH CHECK (
    (actor_type='SYSTEM' AND actor_user_id IS NULL AND ip_address IS NULL AND target_type='gate_command'
     AND target_id>0 AND request_id IS NOT NULL AND CASE action
        WHEN 'step64_simulation_start' THEN outcome='SUCCESS' AND metadata='{}'::jsonb
        WHEN 'step64_simulation_result' THEN outcome IN ('SUCCESS','FAILURE')
            AND jsonb_typeof(metadata->'event_id')='string' AND pg_input_is_valid(metadata->>'event_id','uuid')
            AND jsonb_typeof(metadata->'start_id')='string' AND pg_input_is_valid(metadata->>'start_id','uuid')
            AND metadata->>'result' IN ('OPENED','CLOSED','STOPPED','OBSTACLE','FAULT','BUSY')
            AND metadata-ARRAY['event_id','start_id','result']='{}'::jsonb ELSE false END) IS TRUE);
CREATE POLICY step64_receipt_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (action NOT IN ('step64_simulation_start','step64_simulation_result') OR current_user='faceaccess_gate_outcome_owner');
CREATE POLICY step64_receipt_update ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (action NOT IN ('step64_simulation_start','step64_simulation_result'))
    WITH CHECK (action NOT IN ('step64_simulation_start','step64_simulation_result'));
CREATE POLICY step64_receipt_delete ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (action NOT IN ('step64_simulation_start','step64_simulation_result'));
CREATE UNIQUE INDEX step64_one_transition ON faceaccess.audit_log(organization_id,target_id,action)
    WHERE action IN ('step64_simulation_start','step64_simulation_result');
CREATE UNIQUE INDEX step64_one_start_id ON faceaccess.audit_log(organization_id,request_id) WHERE action='step64_simulation_start';

GRANT SELECT (organization_id,access_point_id,device_id,gate_command_id,event_id,event_type,provenance),
    INSERT (organization_id,access_point_id,device_id,gate_command_id,event_id,event_type,severity,occurred_at,recorded_at,error_code,provenance)
    ON faceaccess.gate_event TO faceaccess_gate_outcome_owner;
CREATE POLICY step64_event_read ON faceaccess.gate_event FOR SELECT TO faceaccess_gate_outcome_owner USING (provenance='SIMULATED');
CREATE POLICY step64_event_append ON faceaccess.gate_event FOR INSERT TO faceaccess_gate_outcome_owner
    WITH CHECK (provenance='SIMULATED' AND device_id IS NOT NULL AND occurred_at=recorded_at);

CREATE FUNCTION faceaccess_api.start_gate_simulation(p_org bigint,p_device bigint,p_fp bytea,p_cert timestamptz,p_command uuid,p_start uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on AS $body$
DECLARE peer jsonb; command record; moment timestamptz; deadline timestamptz;
BEGIN
    IF (p_command<>'00000000-0000-0000-0000-000000000000' AND p_start<>'00000000-0000-0000-0000-000000000000') IS NOT TRUE
        THEN RETURN NULL; END IF;
    peer := faceaccess_api.verify_device(p_org,p_device,p_fp,p_cert);
    IF peer->>'device_type' IS DISTINCT FROM 'GATE_CONTROLLER' THEN RETURN NULL; END IF;
    SELECT g.gate_command_id,g.command_type,g.expires_at INTO command FROM faceaccess.gate_command g
    WHERE g.organization_id=p_org AND g.device_id=p_device AND g.access_point_id=(peer->>'access_point_id')::bigint
        AND g.command_id=p_command AND g.status='ACKNOWLEDGED' AND g.acknowledged_at IS NOT NULL
        AND EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id=p_org AND a.target_id=g.gate_command_id
            AND a.request_id=p_command AND a.outcome='SUCCESS' AND a.occurred_at=g.acknowledged_at
            AND a.action=CASE g.source WHEN 'AUTOMATIC' THEN 'step62_simulator_ack' ELSE 'step63_manual_ack' END);
    IF NOT FOUND THEN RETURN NULL; END IF;
    moment := clock_timestamp();
    deadline := least(command.expires_at,p_cert);
    IF moment>=deadline THEN RETURN NULL; END IF;
    IF command.command_type<>'STOP' AND EXISTS (
        SELECT FROM faceaccess.gate_command g JOIN faceaccess.audit_log a
            ON a.organization_id=g.organization_id AND a.target_id=g.gate_command_id AND a.action='step64_simulation_start'
        WHERE g.organization_id=p_org AND g.access_point_id=(peer->>'access_point_id')::bigint AND g.status='ACKNOWLEDGED'
            AND g.command_type<>'STOP' AND g.gate_command_id<>command.gate_command_id
            AND moment<g.acknowledged_at+interval '5 seconds') THEN RETURN NULL; END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id)
    VALUES(p_org,'SYSTEM','step64_simulation_start','gate_command',command.gate_command_id,'SUCCESS',moment,p_start)
    ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF clock_timestamp()>=deadline THEN RAISE EXCEPTION 'Simulation start expired'; END IF;
    RETURN jsonb_build_object('operation',command.command_type,'remaining_us',
        floor(extract(epoch FROM deadline-moment)*1000000)::bigint);
END;
$body$;

CREATE FUNCTION faceaccess_api.finish_gate_simulation(p_org bigint,p_device bigint,p_fp bytea,p_cert timestamptz,
    p_command uuid,p_start uuid,p_event uuid,p_result text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on AS $body$
DECLARE peer jsonb; command record; previous jsonb; moment timestamptz; deadline timestamptz;
    event_kind text; next_state text;
BEGIN
    IF (p_command<>'00000000-0000-0000-0000-000000000000' AND p_start<>'00000000-0000-0000-0000-000000000000'
        AND p_event<>'00000000-0000-0000-0000-000000000000'
        AND p_result IN ('OPENED','CLOSED','STOPPED','OBSTACLE','FAULT','BUSY')) IS NOT TRUE THEN RETURN NULL; END IF;
    peer := faceaccess_api.verify_device(p_org,p_device,p_fp,p_cert);
    IF peer->>'device_type' IS DISTINCT FROM 'GATE_CONTROLLER' THEN RETURN NULL; END IF;
    SELECT g.gate_command_id,g.command_type,g.status,g.acknowledged_at INTO command FROM faceaccess.gate_command g
    JOIN faceaccess.audit_log a ON a.organization_id=g.organization_id AND a.target_id=g.gate_command_id
        AND a.action='step64_simulation_start' AND a.request_id=p_start AND a.occurred_at<g.expires_at
    WHERE g.organization_id=p_org AND g.device_id=p_device AND g.access_point_id=(peer->>'access_point_id')::bigint AND g.command_id=p_command;
    IF NOT FOUND THEN RETURN NULL; END IF;
    SELECT metadata INTO previous FROM faceaccess.audit_log WHERE organization_id=p_org AND action='step64_simulation_result'
        AND target_id=command.gate_command_id;
    IF FOUND THEN
        IF previous=jsonb_build_object('event_id',p_event,'start_id',p_start,'result',p_result) THEN RETURN command.status; END IF;
        RETURN NULL;
    END IF;
    moment := clock_timestamp();
    deadline := least(command.acknowledged_at+interval '5 seconds',p_cert);
    IF command.status<>'ACKNOWLEDGED' OR command.acknowledged_at IS NULL OR moment>=deadline THEN RETURN NULL; END IF;
    IF NOT (p_result IN ('FAULT','BUSY') OR p_result='OBSTACLE' AND command.command_type='CLOSE'
        OR (p_result,command.command_type) IN (('OPENED','OPEN'),('CLOSED','CLOSE'),('STOPPED','STOP'),('STOPPED','OPEN'),('STOPPED','CLOSE')))
        THEN RETURN NULL; END IF;
    next_state := CASE WHEN p_result IN ('OPENED','CLOSED') OR p_result='STOPPED' AND command.command_type='STOP'
        THEN 'COMPLETED' ELSE 'FAILED' END;
    event_kind := CASE p_result WHEN 'OPENED' THEN 'GATE_OPENED' WHEN 'CLOSED' THEN 'GATE_CLOSED'
        WHEN 'STOPPED' THEN 'GATE_STOPPED' WHEN 'OBSTACLE' THEN 'OBSTACLE_DETECTED' ELSE 'GATE_FAULT' END;
    INSERT INTO faceaccess.gate_event(organization_id,access_point_id,device_id,gate_command_id,event_id,event_type,
        severity,occurred_at,recorded_at,error_code,provenance)
    VALUES(p_org,(peer->>'access_point_id')::bigint,p_device,command.gate_command_id,p_event,event_kind,
        CASE WHEN next_state='COMPLETED' THEN 'INFO' ELSE 'WARNING' END,moment,moment,
        CASE WHEN next_state='FAILED' THEN p_result END,'SIMULATED') ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RETURN NULL; END IF;
    UPDATE faceaccess.gate_command SET status=next_state,completed_at=moment
    WHERE organization_id=p_org AND gate_command_id=command.gate_command_id AND status='ACKNOWLEDGED';
    IF NOT FOUND THEN RAISE EXCEPTION 'Simulation state conflict'; END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'SYSTEM','step64_simulation_result','gate_command',command.gate_command_id,
        CASE WHEN next_state='COMPLETED' THEN 'SUCCESS' ELSE 'FAILURE' END,moment,p_command,
        jsonb_build_object('event_id',p_event,'start_id',p_start,'result',p_result));
    IF clock_timestamp()>=deadline THEN RAISE EXCEPTION 'Simulation reporting expired'; END IF;
    RETURN next_state;
END;
$body$;

CREATE FUNCTION faceaccess_api.record_gate_simulation_observation(p_org bigint,p_device bigint,p_fp bytea,p_cert timestamptz,
    p_event uuid,p_type text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on AS $body$
DECLARE peer jsonb; moment timestamptz;
BEGIN
    IF (p_event<>'00000000-0000-0000-0000-000000000000' AND p_type IN ('PASSAGE_DETECTED','OBSTACLE_DETECTED','EMERGENCY_EGRESS'))
        IS NOT TRUE THEN RETURN false; END IF;
    peer := faceaccess_api.verify_device(p_org,p_device,p_fp,p_cert);
    IF peer->>'device_type' IS DISTINCT FROM 'GATE_CONTROLLER' THEN RETURN false; END IF;
    moment := clock_timestamp();
    INSERT INTO faceaccess.gate_event(organization_id,access_point_id,device_id,event_id,event_type,severity,occurred_at,recorded_at,provenance)
    VALUES(p_org,(peer->>'access_point_id')::bigint,p_device,p_event,p_type,
        CASE WHEN p_type='OBSTACLE_DETECTED' THEN 'WARNING' ELSE 'INFO' END,moment,moment,'SIMULATED') ON CONFLICT DO NOTHING;
    RETURN EXISTS (SELECT FROM faceaccess.gate_event WHERE organization_id=p_org AND event_id=p_event AND event_type=p_type
        AND provenance='SIMULATED' AND device_id=p_device AND access_point_id=(peer->>'access_point_id')::bigint AND gate_command_id IS NULL);
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_api.start_gate_simulation(bigint,bigint,bytea,timestamptz,uuid,uuid),
    faceaccess_api.finish_gate_simulation(bigint,bigint,bytea,timestamptz,uuid,uuid,uuid,text),
    faceaccess_api.record_gate_simulation_observation(bigint,bigint,bytea,timestamptz,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.start_gate_simulation(bigint,bigint,bytea,timestamptz,uuid,uuid),
    faceaccess_api.finish_gate_simulation(bigint,bigint,bytea,timestamptz,uuid,uuid,uuid,text),
    faceaccess_api.record_gate_simulation_observation(bigint,bigint,bytea,timestamptz,uuid,text) TO faceaccess_gate_outcome;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_gate_outcome_owner;
ALTER FUNCTION faceaccess_api.start_gate_simulation(bigint,bigint,bytea,timestamptz,uuid,uuid) OWNER TO faceaccess_gate_outcome_owner;
ALTER FUNCTION faceaccess_api.finish_gate_simulation(bigint,bigint,bytea,timestamptz,uuid,uuid,uuid,text) OWNER TO faceaccess_gate_outcome_owner;
ALTER FUNCTION faceaccess_api.record_gate_simulation_observation(bigint,bigint,bytea,timestamptz,uuid,text) OWNER TO faceaccess_gate_outcome_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_gate_outcome_owner;
