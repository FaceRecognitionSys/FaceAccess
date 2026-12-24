-- Step 58.2. Use the existing tenant lock, biometric tables and protected audit ledger.
GRANT USAGE ON SCHEMA faceaccess,faceaccess_api,faceaccess_auth_internal TO faceaccess_face_enrollment_evidence_owner,faceaccess_face_enrollment_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_face_enrollment_evidence,faceaccess_face_enrollment;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess.set_tenant_context(bigint),
    faceaccess_auth_internal.enter_activation(bigint,uuid),faceaccess_auth_internal.valid_activation_audit(text,jsonb)
    TO faceaccess_face_enrollment_evidence_owner,faceaccess_face_enrollment_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.bio52_template_record(bigint,bigint,bigint,timestamptz)
    TO faceaccess_face_enrollment_owner;

GRANT SELECT (organization_id,is_active,deleted_at) ON faceaccess.organization TO faceaccess_face_enrollment_evidence_owner,faceaccess_face_enrollment_owner;
GRANT SELECT (organization_id,user_id,is_active,deleted_at) ON faceaccess.app_user TO faceaccess_face_enrollment_evidence_owner,faceaccess_face_enrollment_owner;
GRANT UPDATE (user_id) ON faceaccess.app_user TO faceaccess_face_enrollment_owner;
GRANT SELECT (organization_id,user_id,consent_id,purpose,policy_version,policy_document_hash,granted_at,expires_at,withdrawn_at)
    ON faceaccess.biometric_consent TO faceaccess_face_enrollment_evidence_owner,faceaccess_face_enrollment_owner;
CREATE POLICY bio58_org_read ON faceaccess.organization FOR SELECT TO faceaccess_face_enrollment_evidence_owner,faceaccess_face_enrollment_owner USING (true);
CREATE POLICY bio58_user_read ON faceaccess.app_user FOR SELECT TO faceaccess_face_enrollment_evidence_owner,faceaccess_face_enrollment_owner USING (true);
CREATE POLICY bio58_user_lock ON faceaccess.app_user FOR UPDATE TO faceaccess_face_enrollment_owner USING (true) WITH CHECK (false);
CREATE POLICY bio58_consent_read ON faceaccess.biometric_consent FOR SELECT TO faceaccess_face_enrollment_evidence_owner,faceaccess_face_enrollment_owner USING (purpose='FACE_ENTRY');

GRANT SELECT (organization_id,user_id,consent_id,face_data_id,model_name,model_version,embedding_dimension,
    template_revision,registered_at,updated_at,is_active,template_binding_id),
    INSERT (organization_id,user_id,consent_id,embedding_encrypted,encryption_key_ref,encryption_version,
            model_name,model_version,embedding_dimension,registered_at,updated_at,template_binding_id)
    ON faceaccess.face_data TO faceaccess_face_enrollment_owner;
CREATE POLICY bio58_template_read ON faceaccess.face_data FOR SELECT TO faceaccess_face_enrollment_owner USING (true);
CREATE POLICY bio58_template_insert ON faceaccess.face_data FOR INSERT TO faceaccess_face_enrollment_owner
    WITH CHECK (is_active AND template_binding_id IS NOT NULL);

GRANT SELECT (organization_id,actor_user_id,action,target_id,outcome) ON faceaccess.audit_log TO faceaccess_face_enrollment_evidence_owner,faceaccess_face_enrollment_owner;
GRANT SELECT (audit_log_id,occurred_at,request_id,metadata) ON faceaccess.audit_log TO faceaccess_face_enrollment_owner;
GRANT INSERT (organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    ON faceaccess.audit_log TO faceaccess_face_enrollment_evidence_owner,faceaccess_face_enrollment_owner;

CREATE POLICY bio58_consent_receipts ON faceaccess.audit_log FOR SELECT TO faceaccess_face_enrollment_evidence_owner,faceaccess_face_enrollment_owner
    USING (action IN ('bio52_consent_grant','bio52_consent_renew'));
CREATE POLICY bio58_enrollment_receipts ON faceaccess.audit_log FOR SELECT TO faceaccess_face_enrollment_owner
    USING (action IN ('bio58_enrollment_evidence','bio58_template_enroll'));
CREATE POLICY bio58_evidence_insert ON faceaccess.audit_log FOR INSERT TO faceaccess_face_enrollment_evidence_owner
    WITH CHECK ((action='bio58_enrollment_evidence' AND actor_type='USER' AND actor_user_id=target_id
        AND target_type='app_user' AND outcome='SUCCESS' AND ip_address IS NULL AND request_id IS NOT NULL
        AND metadata->>'purpose'='FACE_ENTRY' AND jsonb_typeof(metadata->'consent_id')='number'
        AND jsonb_typeof(metadata->'policy_version')='string' AND metadata->>'policy_hash' ~ '^[a-f0-9]{64}$'
        AND pg_input_is_valid(metadata->>'session_id','uuid') AND pg_input_is_valid(metadata->>'enrollment_request','uuid')
        AND pg_input_is_valid(metadata->>'session_until','timestamptz') AND pg_input_is_valid(metadata->>'expires_at','timestamptz')
        AND metadata - ARRAY['purpose','consent_id','policy_version','policy_hash','session_id',
                             'enrollment_request','session_until','expires_at']='{}'::jsonb) IS TRUE);
CREATE POLICY bio58_success_insert ON faceaccess.audit_log FOR INSERT TO faceaccess_face_enrollment_owner
    WITH CHECK ((action='bio58_template_enroll' AND actor_type='USER' AND actor_user_id>0
        AND target_type='face_data' AND target_id>0 AND outcome='SUCCESS' AND ip_address IS NULL AND request_id IS NOT NULL
        AND jsonb_typeof(metadata->'consent_id')='number' AND jsonb_typeof(metadata->'evidence_audit_id')='number'
        AND metadata - ARRAY['consent_id','evidence_audit_id']='{}'::jsonb) IS TRUE);
CREATE POLICY bio58_receipt_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (CASE action
        WHEN 'bio58_enrollment_evidence' THEN current_user='faceaccess_face_enrollment_evidence_owner'
        WHEN 'bio58_template_enroll' THEN current_user='faceaccess_face_enrollment_owner'
        ELSE true END);
CREATE POLICY bio58_receipt_update ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (action NOT IN ('bio58_enrollment_evidence','bio58_template_enroll'))
    WITH CHECK (action NOT IN ('bio58_enrollment_evidence','bio58_template_enroll'));
CREATE POLICY bio58_receipt_delete ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (action NOT IN ('bio58_enrollment_evidence','bio58_template_enroll'));
CREATE UNIQUE INDEX bio58_evidence_locator ON faceaccess.audit_log (request_id) WHERE action='bio58_enrollment_evidence';
CREATE UNIQUE INDEX bio58_success_evidence ON faceaccess.audit_log (organization_id,(metadata->>'evidence_audit_id'))
    WHERE action='bio58_template_enroll';
CREATE UNIQUE INDEX bio58_success_request ON faceaccess.audit_log (organization_id,request_id)
    WHERE action='bio58_template_enroll';

CREATE FUNCTION faceaccess_auth_internal.bio58_current_consent(p_org bigint,p_user bigint,p_consent bigint,p_now timestamptz)
RETURNS TABLE(policy_version text,policy_hash text,expires_at timestamptz)
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT c.policy_version,encode(c.policy_document_hash,'hex'),c.expires_at
    FROM faceaccess.biometric_consent c JOIN faceaccess.app_user u USING (organization_id,user_id)
    JOIN faceaccess.organization o USING (organization_id)
    WHERE c.organization_id=p_org AND c.user_id=p_user AND c.consent_id=p_consent
        AND c.purpose='FACE_ENTRY' AND c.withdrawn_at IS NULL AND c.granted_at<=p_now
        AND (c.expires_at IS NULL OR p_now<c.expires_at)
        AND u.is_active AND u.deleted_at IS NULL AND o.is_active AND o.deleted_at IS NULL
        AND EXISTS (SELECT FROM faceaccess.audit_log a
            WHERE a.organization_id=p_org AND a.target_id=p_consent AND a.actor_user_id=p_user
            AND a.action IN ('bio52_consent_grant','bio52_consent_renew') AND a.outcome='SUCCESS');
$body$;

CREATE FUNCTION faceaccess_api.record_facial_enrollment_evidence(p_org bigint,p_user bigint,p_session uuid,
    p_session_until timestamptz,p_consent bigint,p_version text,p_hash bytea,p_request uuid,p_proof uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE moment timestamptz; consent record;
BEGIN
    IF (p_org>0 AND p_user>0 AND p_consent>0 AND p_version='isolated-v1' AND octet_length(p_hash)=32
        AND p_session<>'00000000-0000-0000-0000-000000000000' AND isfinite(p_session_until)
        AND p_request<>'00000000-0000-0000-0000-000000000000'
        AND p_proof<>'00000000-0000-0000-0000-000000000000' AND p_request<>p_proof) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_request);
    moment := clock_timestamp();
    IF p_session_until<=moment OR p_session_until>moment+interval '5 minutes' THEN RETURN NULL; END IF;
    SELECT * INTO consent FROM faceaccess_auth_internal.bio58_current_consent(p_org,p_user,p_consent,moment) c
    WHERE c.policy_version=p_version AND c.policy_hash=encode(p_hash,'hex');
    IF NOT FOUND THEN RETURN NULL; END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,target_id,
        outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'USER',p_user,'bio58_enrollment_evidence','app_user',p_user,'SUCCESS',moment,p_proof,
        jsonb_build_object('purpose','FACE_ENTRY','consent_id',p_consent,'policy_version',consent.policy_version,
            'policy_hash',consent.policy_hash,'session_id',p_session,'enrollment_request',p_request,
            'session_until',p_session_until,'expires_at',least(p_session_until,consent.expires_at,moment+interval '5 minutes')));
    RETURN '{"recorded":true}'::jsonb;
END;
$body$;

CREATE FUNCTION faceaccess_auth_internal.bio58_eligible(p_org bigint,p_user bigint,p_session uuid,p_consent bigint,
    p_request uuid,p_proof uuid,p_now timestamptz)
RETURNS TABLE(evidence_id bigint,deadline timestamptz)
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT a.audit_log_id,least(c.expires_at,(a.metadata->>'expires_at')::timestamptz,(a.metadata->>'session_until')::timestamptz)
    FROM faceaccess.audit_log a
    CROSS JOIN faceaccess_auth_internal.bio58_current_consent(p_org,p_user,p_consent,p_now) c
    WHERE a.organization_id=p_org AND a.actor_user_id=p_user AND a.target_id=p_user
        AND a.action='bio58_enrollment_evidence' AND a.outcome='SUCCESS' AND a.request_id=p_proof
        AND a.occurred_at<=p_now AND p_now<(a.metadata->>'expires_at')::timestamptz
        AND p_now<(a.metadata->>'session_until')::timestamptz
        AND a.metadata->>'purpose'='FACE_ENTRY' AND a.metadata->'consent_id'=to_jsonb(p_consent)
        AND a.metadata->>'session_id'=p_session::text AND a.metadata->>'enrollment_request'=p_request::text
        AND a.metadata->>'policy_version'=c.policy_version AND a.metadata->>'policy_hash'=c.policy_hash
        AND NOT EXISTS (SELECT FROM faceaccess.audit_log success WHERE success.organization_id=p_org
            AND success.action='bio58_template_enroll'
            AND (success.request_id=p_request OR success.metadata->>'evidence_audit_id'=a.audit_log_id::text));
$body$;

CREATE FUNCTION faceaccess_api.preflight_facial_enrollment(p_org bigint,p_user bigint,p_session uuid,p_consent bigint,
    p_request uuid,p_proof uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
BEGIN
    IF (p_org>0 AND p_user>0 AND p_consent>0 AND p_request<>'00000000-0000-0000-0000-000000000000') IS NOT TRUE
        THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_request);
    IF EXISTS (SELECT FROM faceaccess_auth_internal.bio58_eligible(p_org,p_user,p_session,p_consent,p_request,p_proof,clock_timestamp()))
        THEN RETURN '{"eligible":true}'::jsonb; END IF;
    RETURN NULL;
END;
$body$;

CREATE FUNCTION faceaccess_api.persist_facial_enrollment(p_org bigint,p_user bigint,p_session uuid,p_consent bigint,
    p_request uuid,p_proof uuid,p_binding uuid,p_cipher bytea,p_key text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE moment timestamptz; proof record; template bigint; response jsonb;
BEGIN
    IF (p_org>0 AND p_user>0 AND p_consent>0 AND p_request<>'00000000-0000-0000-0000-000000000000'
        AND p_binding<>'00000000-0000-0000-0000-000000000000' AND octet_length(p_cipher)=540
        AND p_key ~ '^[A-Za-z0-9._-]{1,64}$') IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_request);
    PERFORM FROM faceaccess.app_user WHERE organization_id=p_org AND user_id=p_user AND is_active AND deleted_at IS NULL FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    moment := clock_timestamp();
    SELECT * INTO proof FROM faceaccess_auth_internal.bio58_eligible(p_org,p_user,p_session,p_consent,p_request,p_proof,moment);
    IF NOT FOUND THEN RETURN NULL; END IF;

    INSERT INTO faceaccess.face_data(organization_id,user_id,consent_id,embedding_encrypted,encryption_key_ref,
        encryption_version,model_name,model_version,embedding_dimension,registered_at,updated_at,template_binding_id)
    VALUES(p_org,p_user,p_consent,p_cipher,p_key,1,'SFace','2021dec',128,moment,moment,p_binding)
    RETURNING face_data_id INTO template;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,target_id,
        outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'USER',p_user,'bio58_template_enroll','face_data',template,'SUCCESS',moment,p_request,
        jsonb_build_object('consent_id',p_consent,'evidence_audit_id',proof.evidence_id));
    response := faceaccess_auth_internal.bio52_template_record(p_org,p_user,template,clock_timestamp());
    IF clock_timestamp()>=proof.deadline OR response->'available' IS DISTINCT FROM 'true'::jsonb
        THEN RAISE EXCEPTION 'Facial enrollment authorization expired'; END IF;
    RETURN response;
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_auth_internal.bio58_current_consent(bigint,bigint,bigint,timestamptz),
    faceaccess_auth_internal.bio58_eligible(bigint,bigint,uuid,bigint,uuid,uuid,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.bio58_current_consent(bigint,bigint,bigint,timestamptz) TO faceaccess_face_enrollment_evidence_owner,faceaccess_face_enrollment_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.bio58_eligible(bigint,bigint,uuid,bigint,uuid,uuid,timestamptz) TO faceaccess_face_enrollment_owner;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_face_enrollment_evidence_owner,faceaccess_face_enrollment_owner;
REVOKE ALL ON FUNCTION faceaccess_api.record_facial_enrollment_evidence(bigint,bigint,uuid,timestamptz,bigint,text,bytea,uuid,uuid),
    faceaccess_api.preflight_facial_enrollment(bigint,bigint,uuid,bigint,uuid,uuid),
    faceaccess_api.persist_facial_enrollment(bigint,bigint,uuid,bigint,uuid,uuid,uuid,bytea,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.record_facial_enrollment_evidence(bigint,bigint,uuid,timestamptz,bigint,text,bytea,uuid,uuid)
    TO faceaccess_face_enrollment_evidence;
GRANT EXECUTE ON FUNCTION faceaccess_api.preflight_facial_enrollment(bigint,bigint,uuid,bigint,uuid,uuid),
    faceaccess_api.persist_facial_enrollment(bigint,bigint,uuid,bigint,uuid,uuid,uuid,bytea,text) TO faceaccess_face_enrollment;
ALTER FUNCTION faceaccess_api.record_facial_enrollment_evidence(bigint,bigint,uuid,timestamptz,bigint,text,bytea,uuid,uuid)
    OWNER TO faceaccess_face_enrollment_evidence_owner;
ALTER FUNCTION faceaccess_api.preflight_facial_enrollment(bigint,bigint,uuid,bigint,uuid,uuid) OWNER TO faceaccess_face_enrollment_owner;
ALTER FUNCTION faceaccess_api.persist_facial_enrollment(bigint,bigint,uuid,bigint,uuid,uuid,uuid,bytea,text) OWNER TO faceaccess_face_enrollment_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_face_enrollment_evidence_owner,faceaccess_face_enrollment_owner;
