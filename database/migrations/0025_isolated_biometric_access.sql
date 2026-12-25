-- Step 61.1. Keep the recognition snapshot contract and share its projection under the tenant lock.
CREATE FUNCTION faceaccess_auth_internal.recognition_candidates_locked(p_org bigint,p_device bigint,p_fingerprint bytea,
    p_cert_until timestamptz,p_point bigint,p_include_envelopes boolean,p_template bigint)
RETURNS jsonb LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
    moment timestamptz; deadline timestamptz; candidate_count integer;
    compatible boolean; descriptors jsonb; envelopes jsonb; snapshot text; winner jsonb;
BEGIN
    IF faceaccess.current_tenant_id() IS DISTINCT FROM p_org THEN RETURN NULL; END IF;
    moment := clock_timestamp();

    WITH eligible AS MATERIALIZED (
        SELECT d.face_data_id,d.embedding_encrypted,d.encryption_key_ref,d.encryption_version,d.model_name,
            d.model_version,d.embedding_dimension,d.template_binding_id,d.template_revision,d.user_id,d.consent_id,
            c.policy_version,c.policy_hash,c.expires_at
        FROM faceaccess.face_data d
        CROSS JOIN LATERAL faceaccess_auth_internal.bio58_current_consent(p_org,d.user_id,d.consent_id,moment) c
        WHERE d.organization_id=p_org AND d.is_active AND d.template_binding_id IS NOT NULL
            AND c.policy_version='isolated-v1'
            -- SHA-256 of the exact isolated-v1 text in the independent subject provider.
            AND c.policy_hash='bcc622641df158720c6ee558e7f232c5caf84072042054777de91c5207f61ed4'
        ORDER BY d.face_data_id
        LIMIT 1001
    ), projected AS (
        SELECT e.*,jsonb_build_object('template_id',face_data_id,'org',p_org,'subject',user_id,'consent',consent_id,
            'binding',template_binding_id,'revision',template_revision,'key_ref',encryption_key_ref,
            'encryption_version',encryption_version,'model_name',model_name,'model_version',model_version,
            'dimension',embedding_dimension) AS binding
        FROM eligible e
    )
    SELECT count(*),min(expires_at),
        coalesce(bool_and((encryption_version=1 AND model_name='SFace' AND model_version='2021dec'
            AND embedding_dimension=128 AND template_binding_id<>'00000000-0000-0000-0000-000000000000'
            AND template_revision>0 AND encryption_key_ref ~ '^[A-Za-z0-9._-]{1,64}$'
            AND octet_length(embedding_encrypted)=540) IS TRUE),true),
        jsonb_agg(jsonb_build_array(binding,policy_version,policy_hash,expires_at,
            encode(sha256(embedding_encrypted),'hex')) ORDER BY face_data_id),
        jsonb_agg(binding || jsonb_build_object('envelope',replace(encode(embedding_encrypted,'base64'),E'\n',''))
            ORDER BY face_data_id) FILTER (WHERE p_include_envelopes),
        (jsonb_agg(jsonb_build_array(user_id,consent_id,template_revision)) FILTER (WHERE face_data_id=p_template))->0
    INTO candidate_count,deadline,compatible,descriptors,envelopes,winner
    FROM projected;

    IF candidate_count>1000 THEN RETURN '{"status":"CAPACITY"}'::jsonb; END IF;
    IF NOT compatible OR clock_timestamp()>=least(deadline,p_cert_until) THEN RETURN NULL; END IF;
    snapshot := encode(sha256(convert_to(jsonb_build_array(p_org,p_device,p_point,
        encode(p_fingerprint,'hex'),p_cert_until,coalesce(descriptors,'[]'::jsonb))::text,'UTF8')),'hex');
    IF p_include_envelopes THEN
        RETURN jsonb_build_object('status','READY','point_id',p_point,'snapshot',snapshot,
            'templates',coalesce(envelopes,'[]'::jsonb));
    END IF;
    IF p_template IS NULL THEN RETURN jsonb_build_object('snapshot',snapshot); END IF;
    RETURN jsonb_build_object('snapshot',snapshot,'winner',winner,'expires_at',least(deadline,p_cert_until));
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_auth_internal.recognition_candidates_locked(bigint,bigint,bytea,timestamptz,bigint,boolean,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.recognition_candidates_locked(bigint,bigint,bytea,timestamptz,bigint,boolean,bigint)
    TO faceaccess_recognition_owner;

CREATE OR REPLACE FUNCTION faceaccess_auth_internal.recognition_candidates(p_org bigint,p_device bigint,p_fingerprint bytea,
    p_cert_until timestamptz,p_include_envelopes boolean)
RETURNS jsonb LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $body$
DECLARE camera jsonb;
BEGIN
    camera := faceaccess_api.verify_device(p_org,p_device,p_fingerprint,p_cert_until);
    IF camera->>'device_type' IS DISTINCT FROM 'CAMERA' THEN RETURN NULL; END IF;
    RETURN faceaccess_auth_internal.recognition_candidates_locked(p_org,p_device,p_fingerprint,p_cert_until,
        (camera->>'access_point_id')::bigint,p_include_envelopes,NULL);
END;
$body$;

CREATE FUNCTION faceaccess_auth_internal.recognition_access_snapshot(p_org bigint,p_device bigint,p_fingerprint bytea,
    p_cert_until timestamptz,p_point bigint,p_template bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET timezone='UTC' AS $body$
DECLARE camera jsonb;
BEGIN
    -- This also acquires the shared advisory lock and installs transaction-local tenant context.
    camera := faceaccess_api.verify_device(p_org,p_device,p_fingerprint,p_cert_until);
    IF camera->>'device_type' IS DISTINCT FROM 'CAMERA'
        OR (camera->>'access_point_id')::bigint IS DISTINCT FROM p_point THEN RETURN NULL; END IF;
    RETURN faceaccess_auth_internal.recognition_candidates_locked(
        p_org,p_device,p_fingerprint,p_cert_until,p_point,false,p_template);
END;
$body$;
REVOKE ALL ON FUNCTION faceaccess_auth_internal.recognition_access_snapshot(bigint,bigint,bytea,timestamptz,bigint,bigint)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.recognition_access_snapshot(bigint,bigint,bytea,timestamptz,bigint,bigint)
    TO faceaccess_biometric_authorization_owner;
GRANT CREATE ON SCHEMA faceaccess_auth_internal TO faceaccess_recognition_owner;
ALTER FUNCTION faceaccess_auth_internal.recognition_access_snapshot(bigint,bigint,bytea,timestamptz,bigint,bigint)
    OWNER TO faceaccess_recognition_owner;
REVOKE CREATE ON SCHEMA faceaccess_auth_internal FROM faceaccess_recognition_owner;

GRANT USAGE ON SCHEMA faceaccess,faceaccess_api,faceaccess_auth_internal TO faceaccess_biometric_authorization_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_biometric_authorization;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess_auth_internal.valid_activation_audit(text,jsonb),
    faceaccess_auth_internal.permission_zone_valid(text),
    faceaccess_auth_internal.permission_period(text,timestamptz,timestamptz,timestamptz),
    faceaccess_auth_internal.permission_schedule_matches(timestamptz,text,time,time),
    faceaccess_auth_internal.permission_applies(bigint,bigint,bigint,timestamptz) TO faceaccess_biometric_authorization_owner;

GRANT SELECT (organization_id,is_active,deleted_at) ON faceaccess.organization TO faceaccess_biometric_authorization_owner;
GRANT SELECT (organization_id,user_id,is_active,deleted_at) ON faceaccess.app_user TO faceaccess_biometric_authorization_owner;
GRANT SELECT (organization_id,access_point_id,zone_id,is_active) ON faceaccess.access_point TO faceaccess_biometric_authorization_owner;
GRANT SELECT (organization_id,zone_id,location_id,is_active) ON faceaccess.zone TO faceaccess_biometric_authorization_owner;
GRANT SELECT (organization_id,location_id,time_zone,is_active) ON faceaccess.location TO faceaccess_biometric_authorization_owner;
GRANT SELECT (organization_id,user_id,plan_id,zone_id,status,start_at,end_at,start_time,end_time)
    ON faceaccess.permission TO faceaccess_biometric_authorization_owner;
GRANT SELECT (organization_id,plan_id,is_active,deleted_at) ON faceaccess.access_plan TO faceaccess_biometric_authorization_owner;
GRANT SELECT (organization_id,user_id,plan_id,status,start_at,end_at)
    ON faceaccess.user_access_plan TO faceaccess_biometric_authorization_owner;
CREATE POLICY step61_eligibility_read ON faceaccess.organization FOR SELECT TO faceaccess_biometric_authorization_owner USING (true);
CREATE POLICY step61_eligibility_read ON faceaccess.app_user FOR SELECT TO faceaccess_biometric_authorization_owner USING (true);
CREATE POLICY step61_eligibility_read ON faceaccess.access_point FOR SELECT TO faceaccess_biometric_authorization_owner USING (true);
CREATE POLICY step61_eligibility_read ON faceaccess.zone FOR SELECT TO faceaccess_biometric_authorization_owner USING (true);
CREATE POLICY step61_eligibility_read ON faceaccess.location FOR SELECT TO faceaccess_biometric_authorization_owner USING (true);
CREATE POLICY step61_eligibility_read ON faceaccess.permission FOR SELECT TO faceaccess_biometric_authorization_owner USING (true);
CREATE POLICY step61_eligibility_read ON faceaccess.access_plan FOR SELECT TO faceaccess_biometric_authorization_owner USING (true);
CREATE POLICY step61_eligibility_read ON faceaccess.user_access_plan FOR SELECT TO faceaccess_biometric_authorization_owner USING (true);

GRANT INSERT (organization_id,user_id,device_id,access_point_id,request_id,occurred_at,recorded_at,location_time_zone,
    result,reason_code,authentication_method,liveness_result) ON faceaccess.access_log TO faceaccess_biometric_authorization_owner;
CREATE POLICY step61_access_log_append ON faceaccess.access_log FOR INSERT TO faceaccess_biometric_authorization_owner
    WITH CHECK ((user_id>0 AND device_id>0 AND access_point_id>0 AND user_anonymized_at IS NULL
        AND authentication_method='FACE' AND liveness_result='PASSED'
        AND ((result='GRANTED' AND reason_code='EFFECTIVE_PERMISSION')
            OR (result='DENIED' AND reason_code='NO_EFFECTIVE_PERMISSION'))) IS TRUE);

GRANT INSERT (organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    ON faceaccess.audit_log TO faceaccess_biometric_authorization_owner;
CREATE POLICY step61_receipt_append ON faceaccess.audit_log FOR INSERT TO faceaccess_biometric_authorization_owner
    WITH CHECK ((action='step61_biometric_access_decision' AND actor_type='DEVICE' AND actor_user_id IS NULL
        AND ip_address IS NULL AND target_type='access_point' AND target_id>0 AND request_id IS NOT NULL
        AND jsonb_typeof(metadata->'camera_id')='number' AND metadata->>'camera_id' ~ '^[1-9][0-9]{0,18}$'
        AND jsonb_typeof(metadata->'attempt_id')='string' AND pg_input_is_valid(metadata->>'attempt_id','uuid')
        AND metadata - ARRAY['camera_id','attempt_id','reason']='{}'::jsonb
        AND CASE outcome WHEN 'SUCCESS' THEN metadata->>'reason'='EFFECTIVE_PERMISSION'
            WHEN 'DENIED' THEN metadata->>'reason'='NO_EFFECTIVE_PERMISSION' ELSE false END) IS TRUE);
CREATE POLICY step61_receipt_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (action<>'step61_biometric_access_decision' OR current_user='faceaccess_biometric_authorization_owner');
CREATE POLICY step61_receipt_update ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (action<>'step61_biometric_access_decision') WITH CHECK (action<>'step61_biometric_access_decision');
CREATE POLICY step61_receipt_delete ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (action<>'step61_biometric_access_decision');
CREATE UNIQUE INDEX step61_one_decision_per_attempt ON faceaccess.audit_log (organization_id,(metadata->>'attempt_id'))
    WHERE action='step61_biometric_access_decision';

CREATE FUNCTION faceaccess_api.authorize_facial_access(p_org bigint,p_device bigint,p_fingerprint bytea,
    p_cert_until timestamptz,p_expires_at timestamptz,p_attempt uuid,p_point bigint,p_snapshot text,
    p_user bigint,p_template bigint,p_revision bigint,p_consent bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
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
    RETURN jsonb_build_object('result',result,'decision_id',decision_id);
END;
$body$;
REVOKE ALL ON FUNCTION faceaccess_api.authorize_facial_access(bigint,bigint,bytea,timestamptz,timestamptz,uuid,bigint,text,
    bigint,bigint,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.authorize_facial_access(bigint,bigint,bytea,timestamptz,timestamptz,uuid,bigint,text,
    bigint,bigint,bigint,bigint) TO faceaccess_biometric_authorization;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_biometric_authorization_owner;
ALTER FUNCTION faceaccess_api.authorize_facial_access(bigint,bigint,bytea,timestamptz,timestamptz,uuid,bigint,text,
    bigint,bigint,bigint,bigint) OWNER TO faceaccess_biometric_authorization_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_biometric_authorization_owner;
