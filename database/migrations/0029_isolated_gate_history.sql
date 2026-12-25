-- Step 65. Gate history is separate from access decisions and analytics.
CREATE INDEX gate_command_history_idx ON faceaccess.gate_command(organization_id,requested_at DESC,gate_command_id DESC);
CREATE INDEX gate_event_history_idx ON faceaccess.gate_event(organization_id,occurred_at DESC,gate_event_id DESC);
CREATE INDEX gate_command_point_history_idx ON faceaccess.gate_command(organization_id,access_point_id,requested_at DESC,gate_command_id DESC);
CREATE INDEX gate_event_point_history_idx ON faceaccess.gate_event(organization_id,access_point_id,occurred_at DESC,gate_event_id DESC);
CREATE INDEX gate_history_command_provenance_idx ON faceaccess.audit_log(organization_id,target_id)
    WHERE action IN ('step62_command_queued','step63_manual_queued');
CREATE UNIQUE INDEX gate_history_receipt_idx ON faceaccess.audit_log(organization_id,request_id)
    WHERE action IN ('step65_command_history_read','step65_event_history_read');

GRANT USAGE ON SCHEMA faceaccess,faceaccess_api,faceaccess_auth_internal TO faceaccess_gate_history_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_gate_history;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess.set_tenant_context(bigint),
    faceaccess_auth_internal.enter_activation(bigint,uuid),faceaccess_auth_internal.history_allowed(bigint,bigint,bigint,bigint,text),
    faceaccess_auth_internal.valid_activation_audit(text,jsonb) TO faceaccess_gate_history_owner;
SET LOCAL ROLE faceaccess_login_session_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.role_admin_live(bigint,bigint,bigint,bigint) TO faceaccess_gate_history_owner;
SET LOCAL ROLE faceaccess_owner;
GRANT SELECT (organization_id,gate_command_id,command_id,access_point_id,device_id,command_type,source,status,requested_at,
    expires_at,acknowledged_at,completed_at) ON faceaccess.gate_command TO faceaccess_gate_history_owner;
GRANT SELECT (organization_id,gate_event_id,event_id,access_point_id,device_id,gate_command_id,event_type,severity,occurred_at,
    recorded_at,provenance) ON faceaccess.gate_event TO faceaccess_gate_history_owner;
CREATE POLICY step65_gate_read ON faceaccess.gate_command FOR SELECT TO faceaccess_gate_history_owner USING (true);
CREATE POLICY step65_gate_read ON faceaccess.gate_event FOR SELECT TO faceaccess_gate_history_owner USING (true);

GRANT SELECT (organization_id,action,request_id,target_id,metadata),
    INSERT (organization_id,actor_user_id,actor_type,action,target_type,outcome,request_id,metadata)
    ON faceaccess.audit_log TO faceaccess_gate_history_owner;
CREATE POLICY step65_receipt_read ON faceaccess.audit_log FOR SELECT TO faceaccess_gate_history_owner
    USING (action IN ('step62_command_queued','step63_manual_queued','step65_command_history_read','step65_event_history_read'));
CREATE POLICY step65_receipt_append ON faceaccess.audit_log FOR INSERT TO faceaccess_gate_history_owner WITH CHECK (
    (actor_type='USER' AND actor_user_id>0 AND outcome='SUCCESS' AND request_id IS NOT NULL AND target_id IS NULL AND ip_address IS NULL
    AND ((action='step65_command_history_read' AND target_type='gate_command') OR (action='step65_event_history_read' AND target_type='gate_event'))
    AND (metadata='{}'::jsonb OR metadata-ARRAY['filter_hash','after_at','after_id']='{}'::jsonb
        AND metadata->>'filter_hash' ~ '^[a-f0-9]{64}$' AND pg_input_is_valid(metadata->>'after_at','timestamptz')
        AND jsonb_typeof(metadata->'after_id')='number' AND metadata->>'after_id' ~ '^[1-9][0-9]{0,18}$')) IS TRUE);
CREATE POLICY step65_receipt_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (action NOT IN ('step65_command_history_read','step65_event_history_read') OR current_user='faceaccess_gate_history_owner');
CREATE POLICY step65_receipt_update ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (action NOT IN ('step65_command_history_read','step65_event_history_read'))
    WITH CHECK (action NOT IN ('step65_command_history_read','step65_event_history_read'));
CREATE POLICY step65_receipt_delete ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (action NOT IN ('step65_command_history_read','step65_event_history_read'));

CREATE FUNCTION faceaccess_auth_internal.gate_history_page(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,
    p_from timestamptz,p_to timestamptz,p_cursor uuid,p_point bigint,p_device bigint,p_first text,p_second text,p_status text,p_commands boolean)
RETURNS jsonb LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $body$
DECLARE request uuid := gen_random_uuid(); receipt_action text; target text; filter_hash text; prior jsonb;
    after_at timestamptz := p_to; after_id bigint := 0; items jsonb; next_at timestamptz; next_id bigint;
BEGIN
    IF (p_org>0 AND p_sid>0 AND p_actor>0 AND isfinite(p_from) AND isfinite(p_to)
        AND p_from<p_to AND p_to-p_from<=interval '31 days' AND (p_point IS NULL OR p_point>0)
        AND (p_device IS NULL OR p_device>0)) IS NOT TRUE THEN RETURN NULL; END IF;
    IF p_commands THEN
        IF (p_first IS NULL OR p_first IN ('AUTOMATIC','MANUAL')) AND (p_second IS NULL OR p_second IN ('OPEN','CLOSE','STOP'))
            AND (p_status IS NULL OR p_status IN ('PENDING','ACKNOWLEDGED','COMPLETED','FAILED','CANCELLED','EXPIRED')) THEN
            receipt_action := 'step65_command_history_read'; target := 'gate_command';
        ELSE RETURN NULL; END IF;
    ELSE
        IF (p_first IS NULL OR p_first IN ('GATE_OPENED','GATE_CLOSED','GATE_STOPPED','OBSTACLE_DETECTED','PASSAGE_DETECTED',
            'GATE_FAULT','DEVICE_OFFLINE','DEVICE_ONLINE','EMERGENCY_EGRESS')) AND (p_second IS NULL OR p_second IN ('INFO','WARNING','CRITICAL')) THEN
            receipt_action := 'step65_event_history_read'; target := 'gate_event';
        ELSE RETURN NULL; END IF;
    END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,request);
    IF NOT faceaccess_auth_internal.history_allowed(p_org,p_sid,p_actor,p_exp,'view_access_logs') THEN RETURN NULL; END IF;
    filter_hash := encode(sha256(convert_to(jsonb_build_array(p_from,p_to,p_point,p_device,p_first,p_second,p_status)::text,'UTF8')),'hex');
    IF p_cursor IS NOT NULL THEN
        SELECT metadata INTO prior FROM faceaccess.audit_log WHERE organization_id=p_org AND action=receipt_action AND request_id=p_cursor;
        IF prior->>'filter_hash' IS DISTINCT FROM filter_hash THEN RETURN NULL; END IF;
        after_at := (prior->>'after_at')::timestamptz; after_id := (prior->>'after_id')::bigint;
    END IF;

    IF p_commands THEN
        WITH page AS MATERIALIZED (
            SELECT gate_command_id,command_id,access_point_id,device_id,command_type,source,status,requested_at,expires_at,
                acknowledged_at,completed_at FROM faceaccess.gate_command
            WHERE organization_id=p_org AND requested_at>=p_from AND requested_at<p_to AND (requested_at,gate_command_id)<(after_at,after_id)
                AND (p_point IS NULL OR access_point_id=p_point) AND (p_device IS NULL OR device_id=p_device)
                AND (p_first IS NULL OR source=p_first) AND (p_second IS NULL OR command_type=p_second) AND (p_status IS NULL OR status=p_status)
            ORDER BY requested_at DESC,gate_command_id DESC LIMIT 51
        ), visible AS MATERIALIZED (
            SELECT v.*,CASE WHEN EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id=p_org
                AND a.target_id=v.gate_command_id AND a.action IN ('step62_command_queued','step63_manual_queued'))
                THEN 'SIMULATED' ELSE 'UNSPECIFIED' END AS provenance
            FROM (SELECT * FROM page ORDER BY requested_at DESC,gate_command_id DESC LIMIT 50) v
        )
        SELECT coalesce((SELECT jsonb_agg(to_jsonb(v) ORDER BY requested_at DESC,gate_command_id DESC) FROM visible v),'[]'),
            n.requested_at,n.gate_command_id INTO items,next_at,next_id
        FROM (SELECT 1) base LEFT JOIN LATERAL (SELECT requested_at,gate_command_id FROM visible
            WHERE (SELECT count(*) FROM page)>50 ORDER BY requested_at,gate_command_id LIMIT 1) n ON true;
    ELSE
        WITH page AS MATERIALIZED (
            SELECT gate_event_id,event_id,access_point_id,device_id,gate_command_id,event_type,severity,occurred_at,recorded_at,provenance
            FROM faceaccess.gate_event WHERE organization_id=p_org AND occurred_at>=p_from AND occurred_at<p_to
                AND (occurred_at,gate_event_id)<(after_at,after_id) AND (p_point IS NULL OR access_point_id=p_point)
                AND (p_device IS NULL OR device_id=p_device) AND (p_first IS NULL OR event_type=p_first) AND (p_second IS NULL OR severity=p_second)
            ORDER BY occurred_at DESC,gate_event_id DESC LIMIT 51
        ), visible AS MATERIALIZED (SELECT * FROM page ORDER BY occurred_at DESC,gate_event_id DESC LIMIT 50)
        SELECT coalesce((SELECT jsonb_agg(to_jsonb(v) ORDER BY occurred_at DESC,gate_event_id DESC) FROM visible v),'[]'),
            n.occurred_at,n.gate_event_id INTO items,next_at,next_id
        FROM (SELECT 1) base LEFT JOIN LATERAL (SELECT occurred_at,gate_event_id FROM visible
            WHERE (SELECT count(*) FROM page)>50 ORDER BY occurred_at,gate_event_id LIMIT 1) n ON true;
    END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_user_id,actor_type,action,target_type,outcome,request_id,metadata)
    VALUES(p_org,p_actor,'USER',receipt_action,target,'SUCCESS',request,
        CASE WHEN next_id IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('filter_hash',filter_hash,'after_at',next_at,'after_id',next_id) END);
    IF NOT faceaccess_auth_internal.history_allowed(p_org,p_sid,p_actor,p_exp,'view_access_logs') THEN
        RAISE EXCEPTION 'Gate history authorization expired';
    END IF;
    RETURN jsonb_build_object('items',items,'next_cursor',CASE WHEN next_id IS NOT NULL THEN request END);
END;
$body$;

CREATE FUNCTION faceaccess_api.admin_gate_command_history(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,
    p_from timestamptz,p_to timestamptz,p_cursor uuid,p_point bigint,p_device bigint,p_source text,p_type text,p_status text)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET timezone='UTC' SET lock_timeout='1s' AS $body$
    SELECT faceaccess_auth_internal.gate_history_page(p_org,p_sid,p_actor,p_exp,p_from,p_to,p_cursor,p_point,p_device,p_source,p_type,p_status,true);
$body$;
CREATE FUNCTION faceaccess_api.admin_gate_event_history(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,
    p_from timestamptz,p_to timestamptz,p_cursor uuid,p_point bigint,p_device bigint,p_type text,p_severity text)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET timezone='UTC' SET lock_timeout='1s' AS $body$
    SELECT faceaccess_auth_internal.gate_history_page(p_org,p_sid,p_actor,p_exp,p_from,p_to,p_cursor,p_point,p_device,p_type,p_severity,NULL,false);
$body$;
REVOKE ALL ON FUNCTION faceaccess_auth_internal.gate_history_page(bigint,bigint,bigint,bigint,timestamptz,timestamptz,uuid,bigint,bigint,text,text,text,boolean),
    faceaccess_api.admin_gate_command_history(bigint,bigint,bigint,bigint,timestamptz,timestamptz,uuid,bigint,bigint,text,text,text),
    faceaccess_api.admin_gate_event_history(bigint,bigint,bigint,bigint,timestamptz,timestamptz,uuid,bigint,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.gate_history_page(bigint,bigint,bigint,bigint,timestamptz,timestamptz,uuid,bigint,bigint,text,text,text,boolean)
    TO faceaccess_gate_history_owner;
GRANT EXECUTE ON FUNCTION faceaccess_api.admin_gate_command_history(bigint,bigint,bigint,bigint,timestamptz,timestamptz,uuid,bigint,bigint,text,text,text),
    faceaccess_api.admin_gate_event_history(bigint,bigint,bigint,bigint,timestamptz,timestamptz,uuid,bigint,bigint,text,text) TO faceaccess_gate_history;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_gate_history_owner;
ALTER FUNCTION faceaccess_api.admin_gate_command_history(bigint,bigint,bigint,bigint,timestamptz,timestamptz,uuid,bigint,bigint,text,text,text)
    OWNER TO faceaccess_gate_history_owner;
ALTER FUNCTION faceaccess_api.admin_gate_event_history(bigint,bigint,bigint,bigint,timestamptz,timestamptz,uuid,bigint,bigint,text,text)
    OWNER TO faceaccess_gate_history_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_gate_history_owner;
