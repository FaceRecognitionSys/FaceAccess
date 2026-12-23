-- Step 54.1. Keep the proof claim and decision in one transaction.
GRANT USAGE ON SCHEMA faceaccess,faceaccess_api,faceaccess_auth_internal TO faceaccess_access_decision_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_access_decision;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess_auth_internal.valid_activation_audit(text,jsonb),
    faceaccess_auth_internal.permission_zone_valid(text),faceaccess_auth_internal.permission_period(text,timestamptz,timestamptz,timestamptz),
    faceaccess_auth_internal.permission_schedule_matches(timestamptz,text,time,time),
    faceaccess_auth_internal.permission_applies(bigint,bigint,bigint,timestamptz) TO faceaccess_access_decision_owner;

GRANT SELECT (organization_id,is_active,deleted_at) ON faceaccess.organization TO faceaccess_access_decision_owner;
CREATE POLICY step54_eligibility_read ON faceaccess.organization FOR SELECT TO faceaccess_access_decision_owner USING (true);
GRANT SELECT (organization_id,user_id,is_active,deleted_at) ON faceaccess.app_user TO faceaccess_access_decision_owner;
CREATE POLICY step54_eligibility_read ON faceaccess.app_user FOR SELECT TO faceaccess_access_decision_owner USING (true);
GRANT SELECT (organization_id,access_point_id,zone_id,is_active) ON faceaccess.access_point TO faceaccess_access_decision_owner;
CREATE POLICY step54_eligibility_read ON faceaccess.access_point FOR SELECT TO faceaccess_access_decision_owner USING (true);
GRANT SELECT (organization_id,zone_id,location_id,is_active) ON faceaccess.zone TO faceaccess_access_decision_owner;
CREATE POLICY step54_eligibility_read ON faceaccess.zone FOR SELECT TO faceaccess_access_decision_owner USING (true);
GRANT SELECT (organization_id,location_id,time_zone,is_active) ON faceaccess.location TO faceaccess_access_decision_owner;
CREATE POLICY step54_eligibility_read ON faceaccess.location FOR SELECT TO faceaccess_access_decision_owner USING (true);
GRANT SELECT (organization_id,user_id,plan_id,zone_id,status,start_at,end_at,start_time,end_time) ON faceaccess.permission TO faceaccess_access_decision_owner;
CREATE POLICY step54_eligibility_read ON faceaccess.permission FOR SELECT TO faceaccess_access_decision_owner USING (true);
GRANT SELECT (organization_id,plan_id,is_active,deleted_at) ON faceaccess.access_plan TO faceaccess_access_decision_owner;
CREATE POLICY step54_eligibility_read ON faceaccess.access_plan FOR SELECT TO faceaccess_access_decision_owner USING (true);
GRANT SELECT (organization_id,user_id,plan_id,status,start_at,end_at) ON faceaccess.user_access_plan TO faceaccess_access_decision_owner;
CREATE POLICY step54_eligibility_read ON faceaccess.user_access_plan FOR SELECT TO faceaccess_access_decision_owner USING (true);

GRANT INSERT (organization_id,user_id,device_id,access_point_id,request_id,occurred_at,recorded_at,
    location_time_zone,result,reason_code,authentication_method,liveness_result) ON faceaccess.access_log TO faceaccess_access_decision_owner;
CREATE POLICY step54_access_log_append ON faceaccess.access_log FOR INSERT TO faceaccess_access_decision_owner
    WITH CHECK ((user_id>0 AND device_id>0 AND access_point_id>0 AND user_anonymized_at IS NULL
        AND authentication_method='PASSWORD' AND liveness_result='NOT_APPLICABLE'
        AND ((result='GRANTED' AND reason_code='EFFECTIVE_PERMISSION')
            OR (result='DENIED' AND reason_code='NO_EFFECTIVE_PERMISSION'))) IS TRUE);

GRANT INSERT (organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    ON faceaccess.audit_log TO faceaccess_access_decision_owner;
CREATE POLICY step54_decision_append ON faceaccess.audit_log FOR INSERT TO faceaccess_access_decision_owner
    WITH CHECK ((action='step54_access_decision' AND actor_type='DEVICE' AND actor_user_id IS NULL
        AND ip_address IS NULL AND target_type='access_point' AND target_id>0
        AND jsonb_typeof(metadata->'terminal_id')='number' AND metadata->>'terminal_id' ~ '^[1-9][0-9]{0,18}$'
        AND jsonb_typeof(metadata->'proof_attempt')='string' AND pg_input_is_valid(metadata->>'proof_attempt','uuid')
        AND metadata=jsonb_build_object('terminal_id',metadata->'terminal_id','proof_attempt',metadata->'proof_attempt',
            'reason',metadata->'reason')
        AND CASE outcome WHEN 'SUCCESS' THEN metadata->>'reason'='EFFECTIVE_PERMISSION'
            WHEN 'DENIED' THEN metadata->>'reason' IN ('NO_EFFECTIVE_PERMISSION','INVALID_LOCATION_TIME_ZONE')
            ELSE false END) IS TRUE);
CREATE POLICY step54_decision_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (action<>'step54_access_decision' OR current_user='faceaccess_access_decision_owner');
CREATE POLICY step54_decision_update ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (action<>'step54_access_decision') WITH CHECK (action<>'step54_access_decision');
CREATE POLICY step54_decision_delete ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (action<>'step54_access_decision');
CREATE UNIQUE INDEX step54_one_decision_per_proof ON faceaccess.audit_log (organization_id,(metadata->>'proof_attempt'))
    WHERE action='step54_access_decision';

-- Preserve the Step 53 consumer's authority, entry point and response shape.
GRANT CREATE ON SCHEMA faceaccess_api,faceaccess_auth_internal TO faceaccess_terminal_proof_owner;
SET LOCAL ROLE faceaccess_terminal_proof_owner;
CREATE FUNCTION faceaccess_auth_internal.claim_terminal_password(p_org bigint,p_device bigint,p_fingerprint bytea,
    p_certificate_until timestamptz,p_attempt uuid,p_point bigint,p_request uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE receipt jsonb; terminal jsonb; moment timestamptz; deadline timestamptz; uid bigint; point bigint;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_attempt);
    SELECT metadata INTO receipt FROM faceaccess.audit_log WHERE organization_id=p_org AND target_id=p_device
        AND action='term53_result' AND request_id=p_attempt AND outcome='SUCCESS';
    IF NOT FOUND OR (receipt->>'terminal_request')::uuid IS DISTINCT FROM p_request
        OR (receipt->>'certificate_until')::timestamptz IS DISTINCT FROM p_certificate_until THEN RETURN NULL; END IF;
    uid:=(receipt->'subject'->>'user')::bigint;
    PERFORM FROM faceaccess.app_user WHERE organization_id=p_org AND user_id=uid FOR UPDATE;
    moment:=clock_timestamp();
    terminal:=faceaccess_auth_internal.term53_terminal(p_org,p_device,p_fingerprint);
    point:=(terminal->>'point')::bigint;
    deadline:=least((receipt->>'expires_at')::timestamptz,p_certificate_until);
    IF (moment<deadline AND terminal=receipt->'terminal' AND (p_point IS NULL OR point=p_point)
        AND faceaccess_auth_internal.term53_subject(p_org,uid,false)=receipt->'subject'
        AND EXISTS (SELECT FROM faceaccess.user_credential c WHERE c.organization_id=p_org AND c.user_id=uid
            AND c.credential_id=(receipt->>'credential')::bigint AND c.credential_type='PASSWORD' AND c.revoked_at IS NULL
            AND c.xmin::text=receipt->>'credential_revision'
            AND (c.expires_at IS NULL OR moment<c.expires_at) AND (c.locked_until IS NULL OR moment>=c.locked_until))) IS NOT TRUE
        THEN RETURN NULL; END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'DEVICE','term53_consumed','device',p_device,'SUCCESS',moment,p_attempt,jsonb_build_object('point',point))
    ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF clock_timestamp()>=deadline THEN RAISE EXCEPTION 'Terminal proof expired'; END IF;
    RETURN jsonb_build_object('organization_id',p_org,'user_id',uid,'credential_id',(receipt->>'credential')::bigint,
        'device_id',p_device,'access_point_id',point,'attempt_id',p_attempt,'decision_at',moment,'proof_expires_at',deadline);
END;
$body$;
REVOKE ALL ON FUNCTION faceaccess_auth_internal.claim_terminal_password(bigint,bigint,bytea,timestamptz,uuid,bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.claim_terminal_password(bigint,bigint,bytea,timestamptz,uuid,bigint,uuid) TO faceaccess_access_decision_owner;
CREATE OR REPLACE FUNCTION faceaccess_api.consume_terminal_password(p_org bigint,p_device bigint,p_fingerprint bytea,
    p_certificate_until timestamptz,p_attempt uuid,p_point bigint,p_request uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
BEGIN
    -- A standalone Step 53 caller must still supply its exact bound point.
    IF p_point IS NULL THEN RETURN NULL; END IF;
    RETURN faceaccess_auth_internal.claim_terminal_password(p_org,p_device,p_fingerprint,p_certificate_until,p_attempt,p_point,p_request)
        - ARRAY['decision_at','proof_expires_at'];
END;
$body$;
SET LOCAL ROLE faceaccess_owner;
REVOKE CREATE ON SCHEMA faceaccess_api,faceaccess_auth_internal FROM faceaccess_terminal_proof_owner;

CREATE FUNCTION faceaccess_api.authorize_terminal_access(p_org bigint,p_device bigint,p_fingerprint bytea,
    p_certificate_until timestamptz,p_attempt uuid,p_request uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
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
    RETURN jsonb_build_object('result',result,'decision_id',decision_id);
END;
$body$;
REVOKE ALL ON FUNCTION faceaccess_api.authorize_terminal_access(bigint,bigint,bytea,timestamptz,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.authorize_terminal_access(bigint,bigint,bytea,timestamptz,uuid,uuid) TO faceaccess_access_decision;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_access_decision_owner;
ALTER FUNCTION faceaccess_api.authorize_terminal_access(bigint,bigint,bytea,timestamptz,uuid,uuid) OWNER TO faceaccess_access_decision_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_access_decision_owner;
