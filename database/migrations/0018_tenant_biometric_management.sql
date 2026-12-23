-- Isolated Step 52.1. Keep existing tables, ownership and restrictive tenant policies.
ALTER TABLE faceaccess.face_data ADD COLUMN template_binding_id uuid UNIQUE;
ALTER TABLE faceaccess.face_data ADD CONSTRAINT face_data_bound_envelope CHECK (
    template_binding_id IS NULL OR (
        template_binding_id<>'00000000-0000-0000-0000-000000000000'
        AND encryption_version=1 AND octet_length(embedding_encrypted)=540
        AND encryption_key_ref ~ '^[A-Za-z0-9._-]{1,64}$'
        AND model_name='SFace' AND model_version='2021dec' AND embedding_dimension=128 AND template_revision=1
    )
);
CREATE TRIGGER face_data_immutable_binding BEFORE UPDATE ON faceaccess.face_data
    FOR EACH ROW WHEN (OLD.template_binding_id IS DISTINCT FROM NEW.template_binding_id)
    EXECUTE FUNCTION faceaccess.reject_identity_change();

GRANT USAGE ON SCHEMA faceaccess,faceaccess_api,faceaccess_auth_internal TO faceaccess_bio_evidence_owner,faceaccess_bio_consent_owner,faceaccess_bio_admin_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_bio_evidence,faceaccess_bio_consent,faceaccess_bio_admin;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess.set_tenant_context(bigint),
    faceaccess_auth_internal.enter_activation(bigint,uuid),faceaccess_auth_internal.valid_activation_audit(text,jsonb)
    TO faceaccess_bio_evidence_owner,faceaccess_bio_consent_owner,faceaccess_bio_admin_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.entitlement_write_allowed(bigint,bigint,bigint,bigint,text) TO faceaccess_bio_admin_owner;
SET LOCAL ROLE faceaccess_login_session_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.role_admin_live(bigint,bigint,bigint,bigint) TO faceaccess_bio_admin_owner;
SET LOCAL ROLE faceaccess_owner;

GRANT SELECT (organization_id,is_active,deleted_at) ON faceaccess.organization TO faceaccess_bio_evidence_owner,faceaccess_bio_consent_owner,faceaccess_bio_admin_owner;
GRANT SELECT (organization_id,user_id,is_active,deleted_at) ON faceaccess.app_user TO faceaccess_bio_evidence_owner,faceaccess_bio_consent_owner,faceaccess_bio_admin_owner;
GRANT UPDATE (user_id) ON faceaccess.app_user TO faceaccess_bio_consent_owner,faceaccess_bio_admin_owner;
CREATE POLICY bio_step52_org_read ON faceaccess.organization FOR SELECT TO faceaccess_bio_evidence_owner,faceaccess_bio_consent_owner,faceaccess_bio_admin_owner USING (true);
CREATE POLICY bio_step52_user_read ON faceaccess.app_user FOR SELECT TO faceaccess_bio_evidence_owner,faceaccess_bio_consent_owner,faceaccess_bio_admin_owner USING (true);
CREATE POLICY bio_step52_user_lock ON faceaccess.app_user FOR UPDATE TO faceaccess_bio_consent_owner,faceaccess_bio_admin_owner USING (true) WITH CHECK (false);

GRANT SELECT (organization_id,user_id,consent_id,policy_version,purpose,granted_at,expires_at,withdrawn_at,withdrawal_reason)
    ON faceaccess.biometric_consent TO faceaccess_bio_consent_owner,faceaccess_bio_admin_owner;
GRANT INSERT (organization_id,user_id,policy_version,policy_document_hash,purpose,collection_method,granted_at,expires_at,recorded_by),
    UPDATE (withdrawn_at,withdrawal_reason) ON faceaccess.biometric_consent TO faceaccess_bio_consent_owner;
CREATE POLICY bio_step52_consent_read ON faceaccess.biometric_consent FOR SELECT TO faceaccess_bio_consent_owner,faceaccess_bio_admin_owner USING (true);
CREATE POLICY bio_step52_consent_create ON faceaccess.biometric_consent FOR INSERT TO faceaccess_bio_consent_owner
    WITH CHECK (purpose='FACE_ENTRY' AND user_id IS NOT NULL AND recorded_by=user_id
        AND collection_method='VERIFIED_SUBJECT' AND withdrawn_at IS NULL);
CREATE POLICY bio_step52_consent_close ON faceaccess.biometric_consent FOR UPDATE TO faceaccess_bio_consent_owner
    USING (purpose='FACE_ENTRY' AND withdrawn_at IS NULL)
    WITH CHECK (purpose='FACE_ENTRY' AND withdrawn_at IS NOT NULL AND withdrawal_reason IN ('WITHDRAWN_BY_SUBJECT','RENEWED'));

GRANT SELECT (organization_id,user_id,consent_id,face_data_id,model_name,model_version,embedding_dimension,
    template_revision,registered_at,updated_at,is_active,template_binding_id), DELETE ON faceaccess.face_data TO faceaccess_bio_consent_owner,faceaccess_bio_admin_owner;
GRANT INSERT (organization_id,user_id,consent_id,embedding_encrypted,encryption_key_ref,encryption_version,
    model_name,model_version,embedding_dimension,registered_at,updated_at,template_binding_id) ON faceaccess.face_data TO faceaccess_bio_admin_owner;
CREATE POLICY bio_step52_template_read ON faceaccess.face_data FOR SELECT TO faceaccess_bio_consent_owner,faceaccess_bio_admin_owner USING (true);
CREATE POLICY bio_step52_template_add ON faceaccess.face_data FOR INSERT TO faceaccess_bio_admin_owner
    WITH CHECK (is_active AND template_binding_id IS NOT NULL);
CREATE POLICY bio_step52_template_remove ON faceaccess.face_data FOR DELETE TO faceaccess_bio_consent_owner,faceaccess_bio_admin_owner USING (true);

GRANT SELECT (organization_id,access_log_id,access_point_id,user_id,authentication_method) ON faceaccess.access_log TO faceaccess_bio_consent_owner,faceaccess_bio_admin_owner;
CREATE POLICY bio_step52_access_read ON faceaccess.access_log FOR SELECT TO faceaccess_bio_consent_owner,faceaccess_bio_admin_owner USING (true);
GRANT SELECT (organization_id,access_point_id,access_log_id,source,command_type,status,acknowledged_at,requested_at,
    face_data_id,biometric_consent_id,password_credential_id,operator_session_id),
    UPDATE (status,completed_at,face_data_id,biometric_consent_id,face_template_revision) ON faceaccess.gate_command TO faceaccess_bio_consent_owner,faceaccess_bio_admin_owner;
CREATE POLICY bio_step52_command_read ON faceaccess.gate_command FOR SELECT TO faceaccess_bio_consent_owner,faceaccess_bio_admin_owner
    USING (source='AUTOMATIC' AND command_type='OPEN' AND acknowledged_at IS NULL AND status IN ('PENDING','CANCELLED'));
CREATE POLICY bio_step52_command_cancel ON faceaccess.gate_command FOR UPDATE TO faceaccess_bio_consent_owner,faceaccess_bio_admin_owner
    USING (source='AUTOMATIC' AND command_type='OPEN' AND status='PENDING' AND acknowledged_at IS NULL
        AND password_credential_id IS NULL AND operator_session_id IS NULL)
    WITH CHECK (source='AUTOMATIC' AND command_type='OPEN' AND status='CANCELLED' AND acknowledged_at IS NULL
        AND password_credential_id IS NULL AND operator_session_id IS NULL);

GRANT INSERT (organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    ON faceaccess.audit_log TO faceaccess_bio_evidence_owner,faceaccess_bio_consent_owner,faceaccess_bio_admin_owner;
GRANT SELECT (organization_id,actor_user_id,action,target_id,occurred_at,request_id,metadata,outcome)
    ON faceaccess.audit_log TO faceaccess_bio_consent_owner;
GRANT SELECT (organization_id,action,target_id,request_id,outcome) ON faceaccess.audit_log TO faceaccess_bio_admin_owner;
CREATE POLICY bio_step52_consent_receipts ON faceaccess.audit_log FOR SELECT TO faceaccess_bio_consent_owner
    USING (action IN ('bio52_evidence','bio52_consent_grant','bio52_consent_renew','bio52_consent_withdraw'));
CREATE POLICY bio_step52_admin_receipts ON faceaccess.audit_log FOR SELECT TO faceaccess_bio_admin_owner
    USING (action IN ('bio52_consent_grant','bio52_consent_renew','bio52_template_enroll','bio52_template_remove'));

CREATE POLICY bio_step52_evidence_add ON faceaccess.audit_log FOR INSERT TO faceaccess_bio_evidence_owner
    WITH CHECK ((action='bio52_evidence' AND actor_type='USER' AND actor_user_id=target_id
        AND target_type='app_user' AND outcome='SUCCESS' AND ip_address IS NULL
        AND metadata->>'purpose'='FACE_ENTRY' AND metadata->>'op' IN ('grant','renew','withdraw')) IS TRUE);
CREATE POLICY bio_step52_consent_audit ON faceaccess.audit_log FOR INSERT TO faceaccess_bio_consent_owner
    WITH CHECK ((action IN ('bio52_consent_grant','bio52_consent_renew','bio52_consent_withdraw')
        AND actor_type='USER' AND actor_user_id IS NOT NULL AND target_type='biometric_consent'
        AND target_id>0 AND outcome='SUCCESS' AND ip_address IS NULL AND metadata ? 'evidence_id') IS TRUE);
CREATE POLICY bio_step52_template_audit ON faceaccess.audit_log FOR INSERT TO faceaccess_bio_admin_owner
    WITH CHECK ((action IN ('bio52_template_enroll','bio52_template_remove') AND actor_type='USER'
        AND actor_user_id IS NOT NULL AND target_type='face_data' AND target_id>0 AND outcome='SUCCESS'
        AND ip_address IS NULL) IS TRUE);
CREATE POLICY bio_step52_audit_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (NOT starts_with(action,'bio52_') OR CASE action
        WHEN 'bio52_evidence' THEN current_user='faceaccess_bio_evidence_owner'
        WHEN 'bio52_consent_grant' THEN current_user='faceaccess_bio_consent_owner'
        WHEN 'bio52_consent_renew' THEN current_user='faceaccess_bio_consent_owner'
        WHEN 'bio52_consent_withdraw' THEN current_user='faceaccess_bio_consent_owner'
        WHEN 'bio52_template_enroll' THEN current_user='faceaccess_bio_admin_owner'
        WHEN 'bio52_template_remove' THEN current_user='faceaccess_bio_admin_owner'
        ELSE false END);
CREATE POLICY bio_step52_audit_update ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (NOT starts_with(action,'bio52_')) WITH CHECK (NOT starts_with(action,'bio52_'));
CREATE POLICY bio_step52_audit_delete ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (NOT starts_with(action,'bio52_'));
CREATE UNIQUE INDEX bio_step52_evidence_id ON faceaccess.audit_log(request_id) WHERE action='bio52_evidence';
CREATE UNIQUE INDEX bio_step52_spent_evidence ON faceaccess.audit_log ((metadata->>'evidence_id'))
    WHERE action IN ('bio52_consent_grant','bio52_consent_renew','bio52_consent_withdraw');
CREATE UNIQUE INDEX bio_step52_consent_request ON faceaccess.audit_log(organization_id,request_id)
    WHERE action IN ('bio52_consent_grant','bio52_consent_renew','bio52_consent_withdraw');
CREATE UNIQUE INDEX bio_step52_template_request ON faceaccess.audit_log(organization_id,request_id)
    WHERE action IN ('bio52_template_enroll','bio52_template_remove');

CREATE FUNCTION faceaccess_auth_internal.bio52_consent_record(p_org bigint,p_user bigint,p_id bigint,p_at timestamptz)
RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT jsonb_build_object('consent_id',consent_id,'user_id',user_id,'purpose',purpose,'policy_version',policy_version,
        'granted_at',granted_at,'expires_at',expires_at,'withdrawn_at',withdrawn_at,
        'state',CASE WHEN withdrawn_at IS NOT NULL THEN 'CLOSED' WHEN expires_at<=p_at THEN 'EXPIRED' ELSE 'CURRENT' END)
    FROM faceaccess.biometric_consent WHERE organization_id=p_org AND user_id=p_user AND consent_id=p_id;
$body$;
CREATE FUNCTION faceaccess_auth_internal.bio52_template_record(p_org bigint,p_user bigint,p_id bigint,p_at timestamptz)
RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT jsonb_build_object('template_id',f.face_data_id,'user_id',f.user_id,'consent_id',f.consent_id,
        'model_name',f.model_name,'model_version',f.model_version,'embedding_dimension',f.embedding_dimension,
        'revision',f.template_revision,'registered_at',f.registered_at,'updated_at',f.updated_at,
        'available',f.is_active AND f.template_binding_id IS NOT NULL AND u.is_active AND u.deleted_at IS NULL
            AND c.purpose='FACE_ENTRY' AND c.withdrawn_at IS NULL AND c.granted_at<=p_at
            AND (c.expires_at IS NULL OR p_at<c.expires_at) AND EXISTS (
                SELECT FROM faceaccess.audit_log a WHERE a.organization_id=p_org AND a.target_id=c.consent_id
                    AND a.action IN ('bio52_consent_grant','bio52_consent_renew') AND a.outcome='SUCCESS'))
    FROM faceaccess.face_data f JOIN faceaccess.biometric_consent c USING (organization_id,user_id,consent_id)
    JOIN faceaccess.app_user u USING (organization_id,user_id)
    WHERE f.organization_id=p_org AND f.user_id=p_user AND f.face_data_id=p_id;
$body$;
CREATE FUNCTION faceaccess_auth_internal.bio52_cancel(p_org bigint,p_user bigint,p_id bigint,p_template bigint,p_at timestamptz)
RETURNS bigint LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $body$
DECLARE affected bigint;
BEGIN
    UPDATE faceaccess.gate_command g SET status='CANCELLED',completed_at=greatest(p_at,g.requested_at),
        face_data_id=NULL,biometric_consent_id=NULL,face_template_revision=NULL
    WHERE g.organization_id=p_org AND g.source='AUTOMATIC' AND g.command_type='OPEN' AND g.status='PENDING'
        AND g.acknowledged_at IS NULL AND g.password_credential_id IS NULL AND g.operator_session_id IS NULL
        AND (g.access_log_id IS NULL OR EXISTS (
            SELECT FROM faceaccess.access_log a WHERE a.organization_id=p_org AND a.access_log_id=g.access_log_id
                AND a.access_point_id=g.access_point_id AND a.user_id=p_user AND a.authentication_method='FACE'))
        AND CASE WHEN p_template IS NOT NULL THEN g.face_data_id=p_template
            ELSE (g.biometric_consent_id=p_id OR g.biometric_consent_id IS NULL AND (
                EXISTS (SELECT FROM faceaccess.face_data f WHERE f.organization_id=p_org AND f.face_data_id=g.face_data_id
                    AND f.user_id=p_user AND f.consent_id=p_id)
                OR g.face_data_id IS NULL AND EXISTS (
                    SELECT FROM faceaccess.access_log a WHERE a.organization_id=p_org AND a.access_log_id=g.access_log_id
                        AND a.access_point_id=g.access_point_id AND a.user_id=p_user AND a.authentication_method='FACE')))
            END;
    GET DIAGNOSTICS affected=ROW_COUNT;
    RETURN affected;
END;
$body$;

CREATE FUNCTION faceaccess_api.record_biometric_evidence(p_org bigint,p_user bigint,p_proof uuid,p_op text,
    p_id bigint,p_version text,p_hash bytea,p_days integer)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE moment timestamptz;
BEGIN
    IF (p_org>0 AND p_user>0 AND p_proof<>'00000000-0000-0000-0000-000000000000'
        AND p_op IN ('grant','renew','withdraw') AND CASE WHEN p_op='grant' THEN p_id IS NULL ELSE p_id>0 END
        AND CASE WHEN p_op='withdraw' THEN p_version IS NULL AND p_hash IS NULL AND p_days IS NULL
            ELSE p_version='isolated-v1' AND octet_length(p_hash)=32 AND p_days=30 END) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_proof);
    IF NOT EXISTS (SELECT FROM faceaccess.app_user u JOIN faceaccess.organization o USING (organization_id)
        WHERE u.organization_id=p_org AND u.user_id=p_user AND u.deleted_at IS NULL AND o.deleted_at IS NULL
            AND (p_op='withdraw' OR u.is_active AND o.is_active)) THEN RETURN NULL; END IF;
    moment := clock_timestamp();
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,target_id,
        outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'USER',p_user,'bio52_evidence','app_user',p_user,'SUCCESS',moment,p_proof,
        jsonb_build_object('op',p_op,'purpose','FACE_ENTRY','consent_id',p_id,'policy_version',p_version,
            'policy_hash',encode(p_hash,'hex'),'days',p_days,'expires_at',moment+interval '5 minutes'));
    RETURN '{"recorded":true}'::jsonb;
END;
$body$;

CREATE FUNCTION faceaccess_api.apply_biometric_consent(p_org bigint,p_user bigint,p_request uuid,p_proof uuid,
    p_op text,p_id bigint,p_version text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE evidence record; prior bigint; target bigint; moment timestamptz; cancelled bigint := 0; removed bigint := 0;
BEGIN
    IF (p_org>0 AND p_user>0 AND p_request<>'00000000-0000-0000-0000-000000000000'
        AND p_proof<>'00000000-0000-0000-0000-000000000000' AND p_op IN ('grant','renew','withdraw')
        AND CASE WHEN p_op='grant' THEN p_id IS NULL ELSE p_id>0 END
        AND CASE WHEN p_op='withdraw' THEN p_version IS NULL ELSE p_version='isolated-v1' END) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_request);
    PERFORM FROM faceaccess.app_user u JOIN faceaccess.organization o USING (organization_id)
    WHERE u.organization_id=p_org AND u.user_id=p_user AND u.deleted_at IS NULL AND o.deleted_at IS NULL
        AND (p_op='withdraw' OR u.is_active AND o.is_active) FOR UPDATE OF u;
    IF NOT FOUND THEN RETURN NULL; END IF;
    SELECT a.occurred_at,a.metadata INTO evidence FROM faceaccess.audit_log a
    WHERE a.organization_id=p_org AND a.request_id=p_proof AND a.action='bio52_evidence' AND a.outcome='SUCCESS'
        AND a.actor_user_id=p_user AND a.target_id=p_user AND a.metadata->>'purpose'='FACE_ENTRY' AND a.metadata->>'op'=p_op
        AND (a.metadata->'consent_id') IS NOT DISTINCT FROM coalesce(to_jsonb(p_id),'null'::jsonb)
        AND (a.metadata->>'policy_version') IS NOT DISTINCT FROM p_version;
    IF NOT FOUND OR EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id=p_org
        AND a.action IN ('bio52_consent_grant','bio52_consent_renew','bio52_consent_withdraw')
        AND (a.request_id=p_request OR a.metadata->>'evidence_id'=p_proof::text)) THEN RETURN NULL; END IF;
    moment := clock_timestamp();
    IF moment<evidence.occurred_at OR moment>=(evidence.metadata->>'expires_at')::timestamptz THEN RETURN NULL; END IF;
    SELECT consent_id INTO prior FROM faceaccess.biometric_consent
    WHERE organization_id=p_org AND user_id=p_user AND purpose='FACE_ENTRY' AND withdrawn_at IS NULL;
    IF prior IS DISTINCT FROM p_id THEN RETURN NULL; END IF;
    IF prior IS NOT NULL THEN
        UPDATE faceaccess.biometric_consent SET withdrawn_at=greatest(moment,granted_at),
            withdrawal_reason=CASE WHEN p_op='renew' THEN 'RENEWED' ELSE 'WITHDRAWN_BY_SUBJECT' END
            WHERE organization_id=p_org AND user_id=p_user AND consent_id=prior AND withdrawn_at IS NULL;
        cancelled := faceaccess_auth_internal.bio52_cancel(p_org,p_user,prior,NULL,moment);
        DELETE FROM faceaccess.face_data WHERE organization_id=p_org AND user_id=p_user AND consent_id=prior;
        GET DIAGNOSTICS removed=ROW_COUNT;
    END IF;
    IF p_op='withdraw' THEN
        target := prior;
    ELSE
        INSERT INTO faceaccess.biometric_consent(organization_id,user_id,policy_version,policy_document_hash,purpose,
            collection_method,granted_at,expires_at,recorded_by)
        VALUES(p_org,p_user,p_version,decode(evidence.metadata->>'policy_hash','hex'),'FACE_ENTRY','VERIFIED_SUBJECT',
            moment,moment+make_interval(days=>(evidence.metadata->>'days')::integer),p_user) RETURNING consent_id INTO target;
    END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,target_id,
        outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'USER',p_user,'bio52_consent_'||p_op,'biometric_consent',target,'SUCCESS',moment,p_request,
        jsonb_build_object('evidence_id',p_proof,'closed_consent_id',prior,'opens_cancelled',cancelled,'templates_removed',removed));
    IF clock_timestamp()>=(evidence.metadata->>'expires_at')::timestamptz THEN RAISE EXCEPTION 'Consent evidence expired'; END IF;
    RETURN faceaccess_auth_internal.bio52_consent_record(p_org,p_user,target,clock_timestamp());
END;
$body$;

CREATE FUNCTION faceaccess_api.admin_biometric_list(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,
    p_kind text,p_user bigint,p_after bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE moment timestamptz; result jsonb;
BEGIN
    IF (p_user>0 AND p_after>=0 AND p_kind IN ('consents','templates')) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,gen_random_uuid());
    IF NOT EXISTS (SELECT FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp) a
        WHERE 'manage_biometrics'=ANY(a.capabilities)) OR NOT EXISTS (
        SELECT FROM faceaccess.app_user WHERE organization_id=p_org AND user_id=p_user AND deleted_at IS NULL) THEN RETURN NULL; END IF;
    moment := clock_timestamp();
    WITH page AS MATERIALIZED (
        SELECT id FROM (
            SELECT consent_id AS id FROM faceaccess.biometric_consent
                WHERE p_kind='consents' AND organization_id=p_org AND user_id=p_user AND purpose='FACE_ENTRY'
            UNION ALL
            SELECT face_data_id AS id FROM faceaccess.face_data
                WHERE p_kind='templates' AND organization_id=p_org AND user_id=p_user
        ) candidates WHERE id>p_after ORDER BY id LIMIT 51
    )
    SELECT jsonb_build_object('items',coalesce(jsonb_agg(CASE WHEN p_kind='consents'
        THEN faceaccess_auth_internal.bio52_consent_record(p_org,p_user,id,moment)
        ELSE faceaccess_auth_internal.bio52_template_record(p_org,p_user,id,moment) END ORDER BY id),'[]'::jsonb),
        'next_after',CASE WHEN (SELECT count(*) FROM page)>50 THEN max(id) END) INTO result
    FROM (SELECT id FROM page ORDER BY id LIMIT 50) visible;
    RETURN result;
END;
$body$;

CREATE FUNCTION faceaccess_api.admin_biometric_template(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,p_op text,
    p_request uuid,p_user bigint,p_consent bigint,p_template bigint,p_revision bigint,p_binding uuid,p_cipher bytea,p_key text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE target bigint; prior_consent bigint; moment timestamptz; cancelled bigint := 0; consent_deadline timestamptz;
BEGIN
    IF (p_request<>'00000000-0000-0000-0000-000000000000' AND p_user>0 AND p_op IN ('enroll','remove')) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_request);
    IF NOT faceaccess_auth_internal.entitlement_write_allowed(p_org,p_sid,p_actor,p_exp,'manage_biometrics')
        OR EXISTS (SELECT FROM faceaccess.audit_log WHERE organization_id=p_org AND request_id=p_request
            AND action IN ('bio52_template_enroll','bio52_template_remove')) THEN RETURN NULL; END IF;
    PERFORM FROM faceaccess.app_user u JOIN faceaccess.organization o USING (organization_id)
        WHERE u.organization_id=p_org AND u.user_id=p_user AND u.deleted_at IS NULL AND o.is_active AND o.deleted_at IS NULL
            AND (p_op='remove' OR u.is_active) FOR UPDATE OF u;
    IF NOT FOUND THEN RETURN NULL; END IF;
    moment := clock_timestamp();
    IF p_op='enroll' THEN
        IF (p_consent>0 AND p_binding<>'00000000-0000-0000-0000-000000000000' AND octet_length(p_cipher)=540
            AND p_key ~ '^[A-Za-z0-9._-]{1,64}$') IS NOT TRUE THEN RETURN NULL; END IF;
        SELECT c.expires_at INTO consent_deadline FROM faceaccess.biometric_consent c
        WHERE c.organization_id=p_org AND c.user_id=p_user AND c.consent_id=p_consent AND c.purpose='FACE_ENTRY'
            AND c.withdrawn_at IS NULL AND c.granted_at<=moment AND (c.expires_at IS NULL OR c.expires_at>moment)
            AND EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id=p_org AND a.target_id=c.consent_id
                AND a.action IN ('bio52_consent_grant','bio52_consent_renew') AND a.outcome='SUCCESS');
        IF NOT FOUND THEN RETURN NULL; END IF;
        INSERT INTO faceaccess.face_data(organization_id,user_id,consent_id,embedding_encrypted,encryption_key_ref,
            encryption_version,model_name,model_version,embedding_dimension,registered_at,updated_at,template_binding_id)
        VALUES(p_org,p_user,p_consent,p_cipher,p_key,1,'SFace','2021dec',128,moment,moment,p_binding)
        RETURNING face_data_id INTO target;
    ELSE
        SELECT consent_id INTO prior_consent FROM faceaccess.face_data WHERE organization_id=p_org AND user_id=p_user
            AND face_data_id=p_template AND template_revision=p_revision;
        IF NOT FOUND THEN RETURN NULL; END IF;
        cancelled := faceaccess_auth_internal.bio52_cancel(p_org,p_user,prior_consent,p_template,moment);
        DELETE FROM faceaccess.face_data WHERE organization_id=p_org AND user_id=p_user AND face_data_id=p_template;
        target := p_template;
    END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,target_id,
        outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'USER',p_actor,'bio52_template_'||p_op,'face_data',target,'SUCCESS',moment,p_request,
        jsonb_build_object('consent_id',coalesce(p_consent,prior_consent),'opens_cancelled',cancelled));
    IF NOT faceaccess_auth_internal.entitlement_write_allowed(p_org,p_sid,p_actor,p_exp,'manage_biometrics')
        OR clock_timestamp()>=consent_deadline THEN RAISE EXCEPTION 'Biometric authorization expired'; END IF;
    IF p_op='remove' THEN RETURN '{"removed":true}'::jsonb; END IF;
    RETURN faceaccess_auth_internal.bio52_template_record(p_org,p_user,target,clock_timestamp());
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_auth_internal.bio52_consent_record(bigint,bigint,bigint,timestamptz),
    faceaccess_auth_internal.bio52_template_record(bigint,bigint,bigint,timestamptz),
    faceaccess_auth_internal.bio52_cancel(bigint,bigint,bigint,bigint,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.bio52_consent_record(bigint,bigint,bigint,timestamptz),
    faceaccess_auth_internal.bio52_cancel(bigint,bigint,bigint,bigint,timestamptz) TO faceaccess_bio_consent_owner,faceaccess_bio_admin_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.bio52_template_record(bigint,bigint,bigint,timestamptz) TO faceaccess_bio_admin_owner;

GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_bio_evidence_owner;
REVOKE ALL ON FUNCTION faceaccess_api.record_biometric_evidence(bigint,bigint,uuid,text,bigint,text,bytea,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.record_biometric_evidence(bigint,bigint,uuid,text,bigint,text,bytea,integer) TO faceaccess_bio_evidence;
ALTER FUNCTION faceaccess_api.record_biometric_evidence(bigint,bigint,uuid,text,bigint,text,bytea,integer) OWNER TO faceaccess_bio_evidence_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_bio_evidence_owner;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_bio_consent_owner;
REVOKE ALL ON FUNCTION faceaccess_api.apply_biometric_consent(bigint,bigint,uuid,uuid,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.apply_biometric_consent(bigint,bigint,uuid,uuid,text,bigint,text) TO faceaccess_bio_consent;
ALTER FUNCTION faceaccess_api.apply_biometric_consent(bigint,bigint,uuid,uuid,text,bigint,text) OWNER TO faceaccess_bio_consent_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_bio_consent_owner;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_bio_admin_owner;
REVOKE ALL ON FUNCTION faceaccess_api.admin_biometric_list(bigint,bigint,bigint,bigint,text,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.admin_biometric_list(bigint,bigint,bigint,bigint,text,bigint,bigint) TO faceaccess_bio_admin;
ALTER FUNCTION faceaccess_api.admin_biometric_list(bigint,bigint,bigint,bigint,text,bigint,bigint) OWNER TO faceaccess_bio_admin_owner;
REVOKE ALL ON FUNCTION faceaccess_api.admin_biometric_template(bigint,bigint,bigint,bigint,text,uuid,bigint,bigint,bigint,bigint,uuid,bytea,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.admin_biometric_template(bigint,bigint,bigint,bigint,text,uuid,bigint,bigint,bigint,bigint,uuid,bytea,text) TO faceaccess_bio_admin;
ALTER FUNCTION faceaccess_api.admin_biometric_template(bigint,bigint,bigint,bigint,text,uuid,bigint,bigint,bigint,bigint,uuid,bytea,text) OWNER TO faceaccess_bio_admin_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_bio_admin_owner;
