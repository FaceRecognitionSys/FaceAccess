-- Step 59.1. The existing device verifier acquires the tenant lock and initializes context.
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_recognition_reader;
GRANT USAGE ON SCHEMA faceaccess,faceaccess_api,faceaccess_auth_internal TO faceaccess_recognition_owner;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),
    faceaccess_auth_internal.bio58_current_consent(bigint,bigint,bigint,timestamptz) TO faceaccess_recognition_owner;
SET LOCAL ROLE faceaccess_device_identity_owner;
GRANT EXECUTE ON FUNCTION faceaccess_api.verify_device(bigint,bigint,bytea,timestamptz) TO faceaccess_recognition_owner;
SET LOCAL ROLE faceaccess_owner;

GRANT SELECT (organization_id,is_active,deleted_at) ON faceaccess.organization TO faceaccess_recognition_owner;
GRANT SELECT (organization_id,user_id,is_active,deleted_at) ON faceaccess.app_user TO faceaccess_recognition_owner;
GRANT SELECT (organization_id,user_id,consent_id,purpose,policy_version,policy_document_hash,granted_at,expires_at,withdrawn_at)
    ON faceaccess.biometric_consent TO faceaccess_recognition_owner;
GRANT SELECT (organization_id,actor_user_id,action,target_id,outcome) ON faceaccess.audit_log TO faceaccess_recognition_owner;
GRANT SELECT (organization_id,user_id,consent_id,face_data_id,template_binding_id,template_revision,is_active,
    encryption_version,encryption_key_ref,embedding_encrypted,embedding_dimension,model_name,model_version)
    ON faceaccess.face_data TO faceaccess_recognition_owner;

CREATE POLICY recognition_org_read ON faceaccess.organization FOR SELECT TO faceaccess_recognition_owner USING (true);
CREATE POLICY recognition_user_read ON faceaccess.app_user FOR SELECT TO faceaccess_recognition_owner USING (true);
CREATE POLICY recognition_consent_read ON faceaccess.biometric_consent FOR SELECT TO faceaccess_recognition_owner
    USING (purpose='FACE_ENTRY');
CREATE POLICY recognition_receipt_read ON faceaccess.audit_log FOR SELECT TO faceaccess_recognition_owner
    USING (action IN ('bio52_consent_grant','bio52_consent_renew') AND outcome='SUCCESS');
CREATE POLICY recognition_template_read ON faceaccess.face_data FOR SELECT TO faceaccess_recognition_owner
    USING (is_active AND template_binding_id IS NOT NULL);

CREATE FUNCTION faceaccess_auth_internal.recognition_candidates(p_org bigint,p_device bigint,p_fingerprint bytea,
    p_cert_until timestamptz,p_include_envelopes boolean)
RETURNS jsonb LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $body$
DECLARE
    camera jsonb; moment timestamptz; deadline timestamptz; candidate_count integer;
    compatible boolean; descriptors jsonb; envelopes jsonb; snapshot text;
BEGIN
    camera := faceaccess_api.verify_device(p_org,p_device,p_fingerprint,p_cert_until);
    IF camera->>'device_type' IS DISTINCT FROM 'CAMERA' THEN RETURN NULL; END IF;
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
            ORDER BY face_data_id) FILTER (WHERE p_include_envelopes)
    INTO candidate_count,deadline,compatible,descriptors,envelopes
    FROM projected;

    IF candidate_count>1000 THEN RETURN '{"status":"CAPACITY"}'::jsonb; END IF;
    IF NOT compatible OR clock_timestamp()>=least(deadline,p_cert_until) THEN RETURN NULL; END IF;
    snapshot := encode(sha256(convert_to(jsonb_build_array(p_org,p_device,camera->'access_point_id',
        encode(p_fingerprint,'hex'),p_cert_until,coalesce(descriptors,'[]'::jsonb))::text,'UTF8')),'hex');
    IF p_include_envelopes THEN
        RETURN jsonb_build_object('status','READY','point_id',camera->'access_point_id','snapshot',snapshot,
            'templates',coalesce(envelopes,'[]'::jsonb));
    END IF;
    RETURN jsonb_build_object('snapshot',snapshot);
END;
$body$;

CREATE FUNCTION faceaccess_api.snapshot_facial_recognition(p_org bigint,p_device bigint,p_fingerprint bytea,p_cert_until timestamptz)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET timezone='UTC' AS $body$
    SELECT faceaccess_auth_internal.recognition_candidates(p_org,p_device,p_fingerprint,p_cert_until,true);
$body$;

CREATE FUNCTION faceaccess_api.revalidate_facial_recognition(p_org bigint,p_device bigint,p_fingerprint bytea,
    p_cert_until timestamptz,p_snapshot text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET timezone='UTC' AS $body$
BEGIN
    IF (octet_length(p_snapshot)=64 AND p_snapshot ~ '^[a-f0-9]{64}$') IS NOT TRUE THEN RETURN false; END IF;
    RETURN coalesce((faceaccess_auth_internal.recognition_candidates(p_org,p_device,p_fingerprint,p_cert_until,false)
        ->>'snapshot')=p_snapshot,false);
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_auth_internal.recognition_candidates(bigint,bigint,bytea,timestamptz,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.recognition_candidates(bigint,bigint,bytea,timestamptz,boolean)
    TO faceaccess_recognition_owner;
REVOKE ALL ON FUNCTION faceaccess_api.snapshot_facial_recognition(bigint,bigint,bytea,timestamptz),
    faceaccess_api.revalidate_facial_recognition(bigint,bigint,bytea,timestamptz,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.snapshot_facial_recognition(bigint,bigint,bytea,timestamptz),
    faceaccess_api.revalidate_facial_recognition(bigint,bigint,bytea,timestamptz,text) TO faceaccess_recognition_reader;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_recognition_owner;
ALTER FUNCTION faceaccess_api.snapshot_facial_recognition(bigint,bigint,bytea,timestamptz) OWNER TO faceaccess_recognition_owner;
ALTER FUNCTION faceaccess_api.revalidate_facial_recognition(bigint,bigint,bytea,timestamptz,text) OWNER TO faceaccess_recognition_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_recognition_owner;
