-- Isolated Step 53.1. The audit ledger carries protected, tenant-bound transition receipts.
GRANT USAGE ON SCHEMA faceaccess,faceaccess_api,faceaccess_auth_internal TO faceaccess_terminal_evidence_owner,faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_terminal_evidence,faceaccess_terminal_setup,faceaccess_terminal_verify,faceaccess_terminal_proof;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess.set_tenant_context(bigint),
    faceaccess_auth_internal.enter_activation(bigint,uuid),faceaccess_auth_internal.valid_activation_audit(text,jsonb) TO faceaccess_terminal_evidence_owner,faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.activation_envelope(bytea,text)
    TO faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.user_admin_protected(bigint,bigint,timestamptz)
    TO faceaccess_terminal_setup_owner;
GRANT SELECT (organization_id,is_active,deleted_at,xmin) ON faceaccess.organization TO faceaccess_terminal_evidence_owner,faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner;
CREATE POLICY terminal_step53_read ON faceaccess.organization FOR SELECT TO faceaccess_terminal_evidence_owner,faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner USING (true);
GRANT SELECT (organization_id,user_id,role_id,is_active,deleted_at,xmin) ON faceaccess.app_user TO faceaccess_terminal_evidence_owner,faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner;
CREATE POLICY terminal_step53_read ON faceaccess.app_user FOR SELECT TO faceaccess_terminal_evidence_owner,faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner USING (true);
GRANT SELECT (organization_id,role_id,name,is_system_role,xmin) ON faceaccess.role TO faceaccess_terminal_evidence_owner,faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner;
CREATE POLICY terminal_step53_read ON faceaccess.role FOR SELECT TO faceaccess_terminal_evidence_owner,faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner USING (true);
GRANT SELECT (organization_id,role_id,capability_code) ON faceaccess.role_capability TO faceaccess_terminal_evidence_owner,faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner;
CREATE POLICY terminal_step53_read ON faceaccess.role_capability FOR SELECT TO faceaccess_terminal_evidence_owner,faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner USING (true);
GRANT SELECT (organization_id,credential_id,user_id,credential_type,expires_at,revoked_at,locked_until,xmin) ON faceaccess.user_credential TO faceaccess_terminal_evidence_owner,faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner;
CREATE POLICY terminal_step53_read ON faceaccess.user_credential FOR SELECT TO faceaccess_terminal_evidence_owner,faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner USING (credential_type='PASSWORD');
GRANT SELECT (username) ON faceaccess.app_user TO faceaccess_terminal_verify_owner;
GRANT SELECT (created_at) ON faceaccess.app_user TO faceaccess_terminal_setup_owner;
GRANT UPDATE (user_id) ON faceaccess.app_user TO faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner;
CREATE POLICY terminal_step53_user_lock ON faceaccess.app_user FOR UPDATE TO faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner USING (true) WITH CHECK (false);
GRANT INSERT (organization_id,user_id,credential_type,secret_hash,created_at), UPDATE (revoked_at)
    ON faceaccess.user_credential TO faceaccess_terminal_setup_owner;
CREATE POLICY terminal_step53_credential_insert ON faceaccess.user_credential FOR INSERT TO faceaccess_terminal_setup_owner
    WITH CHECK (credential_type='PASSWORD' AND revoked_at IS NULL AND locked_until IS NULL AND failed_attempts=0);
CREATE POLICY terminal_step53_revoke ON faceaccess.user_credential FOR UPDATE TO faceaccess_terminal_setup_owner
    USING (credential_type='PASSWORD' AND revoked_at IS NULL) WITH CHECK (credential_type='PASSWORD' AND revoked_at IS NOT NULL);
-- Restrict verifier column access to the exact Step 53 credential provenance.
CREATE POLICY terminal_step53_verifier_scope ON faceaccess.user_credential AS RESTRICTIVE FOR SELECT TO faceaccess_terminal_verify_owner
    USING (EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id=user_credential.organization_id
        AND a.action='term53_enrolled' AND a.outcome='SUCCESS' AND a.target_id=user_credential.credential_id
        AND a.actor_user_id=user_credential.user_id));
GRANT SELECT (secret_hash,failed_attempts), UPDATE (failed_attempts,locked_until,last_used_at)
    ON faceaccess.user_credential TO faceaccess_terminal_verify_owner;
CREATE POLICY terminal_step53_counters ON faceaccess.user_credential FOR UPDATE TO faceaccess_terminal_verify_owner
    USING (credential_type='PASSWORD' AND revoked_at IS NULL)
    WITH CHECK (credential_type='PASSWORD' AND revoked_at IS NULL);

GRANT SELECT (organization_id,device_id,access_point_id,device_type,is_active,revoked_at,certificate_fingerprint,revision,xmin) ON faceaccess.device TO faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner;
CREATE POLICY terminal_step53_device_read ON faceaccess.device FOR SELECT TO faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner USING (true);
GRANT SELECT (organization_id,access_point_id,zone_id,is_active,xmin) ON faceaccess.access_point TO faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner;
CREATE POLICY terminal_step53_device_read ON faceaccess.access_point FOR SELECT TO faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner USING (true);
GRANT SELECT (organization_id,zone_id,location_id,is_active,xmin) ON faceaccess.zone TO faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner;
CREATE POLICY terminal_step53_device_read ON faceaccess.zone FOR SELECT TO faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner USING (true);
GRANT SELECT (organization_id,location_id,is_active,xmin) ON faceaccess.location TO faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner;
CREATE POLICY terminal_step53_device_read ON faceaccess.location FOR SELECT TO faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner USING (true);
GRANT SELECT (organization_id,device_id,access_point_id,state,fingerprint) ON faceaccess_auth_internal.device_enrollment TO faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner;
CREATE POLICY terminal_step53_enrolled_read ON faceaccess_auth_internal.device_enrollment FOR SELECT TO faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner
    USING (state='CONSUMED');

GRANT INSERT (organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    ON faceaccess.audit_log TO faceaccess_terminal_evidence_owner,faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner;
GRANT SELECT (organization_id,actor_user_id,action,target_id,outcome,occurred_at,request_id,metadata)
    ON faceaccess.audit_log TO faceaccess_terminal_evidence_owner,faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner;
GRANT SELECT (target_type) ON faceaccess.audit_log TO faceaccess_terminal_setup_owner;
CREATE POLICY terminal_step53_lifecycle_audit_read ON faceaccess.audit_log FOR SELECT TO faceaccess_terminal_evidence_owner,faceaccess_terminal_setup_owner
    USING (action IN ('term53_evidence','term53_enrolled','term53_revoked','organization_provisioned','initial_admin_password_enrolled',
        'initial_admin_activation_issued','initial_admin_activated','initial_admin_enrollment_authorized','initial_admin_activation_held'));
CREATE POLICY terminal_step53_verification_audit_read ON faceaccess.audit_log FOR SELECT TO faceaccess_terminal_verify_owner
    USING (action IN ('term53_enrolled','term53_attempt','term53_result'));
CREATE POLICY terminal_step53_consumption_audit_read ON faceaccess.audit_log FOR SELECT TO faceaccess_terminal_proof_owner
    USING (action IN ('term53_enrolled','term53_result','term53_consumed'));
CREATE POLICY terminal_step53_audit_add ON faceaccess.audit_log FOR INSERT TO faceaccess_terminal_evidence_owner,faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner
    WITH CHECK (starts_with(action,'term53_') AND ip_address IS NULL AND target_id>0
        AND request_id<>'00000000-0000-0000-0000-000000000000'
        AND CASE
            WHEN action IN ('term53_evidence','term53_enrolled','term53_revoked') THEN actor_type='USER'
                AND actor_user_id IS NOT NULL AND outcome='SUCCESS'
                AND target_type=CASE WHEN action='term53_evidence' THEN 'app_user' ELSE 'user_credential' END
            ELSE actor_type='DEVICE' AND actor_user_id IS NULL AND target_type='device'
                AND (outcome='SUCCESS' OR action='term53_result' AND outcome='DENIED')
        END);
CREATE POLICY terminal_step53_audit_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (NOT starts_with(action,'term53_') OR CASE action
        WHEN 'term53_evidence' THEN current_user='faceaccess_terminal_evidence_owner'
        WHEN 'term53_enrolled' THEN current_user='faceaccess_terminal_setup_owner'
        WHEN 'term53_revoked' THEN current_user='faceaccess_terminal_setup_owner'
        WHEN 'term53_attempt' THEN current_user='faceaccess_terminal_verify_owner'
        WHEN 'term53_result' THEN current_user='faceaccess_terminal_verify_owner'
        WHEN 'term53_consumed' THEN current_user='faceaccess_terminal_proof_owner' ELSE false END);
CREATE POLICY terminal_step53_audit_update ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (NOT starts_with(action,'term53_')) WITH CHECK (NOT starts_with(action,'term53_'));
CREATE POLICY terminal_step53_audit_delete ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (NOT starts_with(action,'term53_'));
CREATE UNIQUE INDEX terminal_step53_receipt ON faceaccess.audit_log (organization_id,action,request_id)
    WHERE starts_with(action,'term53_');
CREATE UNIQUE INDEX terminal_step53_setup_evidence ON faceaccess.audit_log (organization_id,(metadata->>'evidence_id'))
    WHERE action IN ('term53_enrolled','term53_revoked');
CREATE UNIQUE INDEX terminal_step53_device_request ON faceaccess.audit_log (organization_id,target_id,(metadata->>'terminal_request'))
    WHERE action='term53_attempt';
CREATE INDEX terminal_step53_device_window ON faceaccess.audit_log (organization_id,target_id,occurred_at)
    WHERE action='term53_attempt';

CREATE FUNCTION faceaccess_auth_internal.term53_subject(p_org bigint,p_user bigint,p_suspended boolean)
RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT jsonb_build_object('user',u.user_id,'user_revision',u.xmin::text,'role',r.role_id,'role_revision',r.xmin::text)
    FROM faceaccess.app_user u JOIN faceaccess.role r USING (organization_id,role_id)
    JOIN faceaccess.organization o USING (organization_id)
    WHERE u.organization_id=p_org AND u.user_id=p_user AND u.deleted_at IS NULL AND o.is_active AND o.deleted_at IS NULL
        AND (u.is_active OR p_suspended) AND r.is_system_role AND r.name='Visitor'
        AND NOT EXISTS (SELECT FROM faceaccess.role_capability rc WHERE rc.organization_id=p_org AND rc.role_id=r.role_id);
$body$;

CREATE FUNCTION faceaccess_auth_internal.term53_credential(p_org bigint,p_user bigint)
RETURNS TABLE (id bigint,deadline timestamptz,locked timestamptz)
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT c.credential_id,c.expires_at,c.locked_until FROM faceaccess.user_credential c
    WHERE c.organization_id=p_org AND c.user_id=p_user AND c.credential_type='PASSWORD' AND c.revoked_at IS NULL
        AND EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id=p_org AND a.target_id=c.credential_id
            AND a.actor_user_id=p_user AND a.action='term53_enrolled' AND a.outcome='SUCCESS');
$body$;

CREATE FUNCTION faceaccess_auth_internal.term53_terminal(p_org bigint,p_device bigint,p_fingerprint bytea)
RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT jsonb_build_object('point',ap.access_point_id,'device_revision',d.revision,'device_row',d.xmin::text,
        'org_revision',o.xmin::text,'point_revision',ap.xmin::text,'zone_revision',z.xmin::text,'location_revision',l.xmin::text)
    FROM faceaccess.device d JOIN faceaccess.access_point ap USING (organization_id,access_point_id)
    JOIN faceaccess.zone z USING (organization_id,zone_id) JOIN faceaccess.location l USING (organization_id,location_id)
    JOIN faceaccess.organization o USING (organization_id)
    WHERE d.organization_id=p_org AND d.device_id=p_device AND d.device_type='TERMINAL' AND d.is_active AND d.revoked_at IS NULL
        AND o.is_active AND o.deleted_at IS NULL AND ap.is_active AND z.is_active AND l.is_active
        AND d.certificate_fingerprint=p_fingerprint
        AND EXISTS (SELECT FROM faceaccess_auth_internal.device_enrollment e WHERE e.organization_id=p_org
            AND e.device_id=p_device AND e.access_point_id=d.access_point_id AND e.state='CONSUMED' AND e.fingerprint=p_fingerprint);
$body$;

CREATE FUNCTION faceaccess_api.record_terminal_password_evidence(p_org bigint,p_user bigint,p_evidence uuid,p_op text,p_session_until double precision)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE target bigint; moment timestamptz; deadline timestamptz;
BEGIN
    IF (p_evidence<>'00000000-0000-0000-0000-000000000000' AND p_user>0 AND p_op IN ('enroll','revoke')
        AND p_session_until BETWEEN 1 AND 253402300799) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_evidence);
    IF faceaccess_auth_internal.term53_subject(p_org,p_user,p_op='revoke') IS NULL THEN RETURN NULL; END IF;
    IF p_op='revoke' THEN
        SELECT id INTO target FROM faceaccess_auth_internal.term53_credential(p_org,p_user);
        IF NOT FOUND THEN RETURN NULL; END IF;
    END IF;
    moment:=clock_timestamp();
    deadline:=least(to_timestamp(p_session_until),moment+interval '5 minutes');
    IF deadline<=moment THEN RETURN NULL; END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'USER',p_user,'term53_evidence','app_user',p_user,'SUCCESS',moment,p_evidence,
        jsonb_build_object('op',p_op,'credential',target,'expires_at',deadline))
    ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RETURN NULL; END IF;
    RETURN '{"recorded":true}'::jsonb;
END;
$body$;

CREATE FUNCTION faceaccess_api.apply_terminal_password(p_org bigint,p_user bigint,p_request uuid,p_evidence uuid,p_op text,p_hash text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE evidence jsonb; target bigint; moment timestamptz; deadline timestamptz; user_created timestamptz;
BEGIN
    IF (p_user>0 AND p_request<>'00000000-0000-0000-0000-000000000000'
        AND p_evidence<>'00000000-0000-0000-0000-000000000000' AND p_op IN ('enroll','revoke')
        AND CASE WHEN p_op='revoke' THEN p_hash IS NULL ELSE
        p_hash ~ '^[$]argon2id[$]v=19[$]m=65536,t=3,p=1[$][A-Za-z0-9+/]{21}[AQgw][$][A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]$' END)
        IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_request);
    SELECT created_at INTO user_created FROM faceaccess.app_user WHERE organization_id=p_org AND user_id=p_user FOR UPDATE;
    IF NOT FOUND OR faceaccess_auth_internal.term53_subject(p_org,p_user,p_op='revoke') IS NULL THEN RETURN NULL; END IF;
    SELECT a.metadata INTO evidence FROM faceaccess.audit_log a
        WHERE a.organization_id=p_org AND a.actor_user_id=p_user AND a.target_id=p_user AND a.action='term53_evidence'
            AND a.request_id=p_evidence AND a.outcome='SUCCESS' AND a.metadata->>'op'=p_op;
    IF NOT FOUND OR EXISTS (SELECT FROM faceaccess.audit_log WHERE organization_id=p_org
        AND action IN ('term53_enrolled','term53_revoked') AND (metadata->>'evidence_id'=p_evidence::text OR request_id=p_request))
        THEN RETURN NULL; END IF;
    moment:=clock_timestamp();
    deadline:=(evidence->>'expires_at')::timestamptz;
    IF (moment<deadline) IS NOT TRUE THEN RETURN NULL; END IF;
    IF p_op='enroll' THEN
        IF EXISTS (SELECT FROM faceaccess.user_credential WHERE organization_id=p_org AND user_id=p_user AND credential_type='PASSWORD')
            OR EXISTS (SELECT FROM faceaccess.audit_log WHERE organization_id=p_org AND actor_user_id=p_user
                AND action='term53_enrolled' AND outcome='SUCCESS')
            OR faceaccess_auth_internal.user_admin_protected(p_org,p_user,user_created) THEN RETURN NULL; END IF;
        INSERT INTO faceaccess.user_credential(organization_id,user_id,credential_type,secret_hash,created_at)
            VALUES(p_org,p_user,'PASSWORD',p_hash,moment) RETURNING credential_id INTO target;
    ELSE
        SELECT id INTO target FROM faceaccess_auth_internal.term53_credential(p_org,p_user)
            WHERE id=(evidence->>'credential')::bigint;
        IF NOT FOUND THEN RETURN NULL; END IF;
        UPDATE faceaccess.user_credential SET revoked_at=moment WHERE organization_id=p_org AND credential_id=target;
        IF NOT FOUND THEN RAISE EXCEPTION 'Terminal credential revocation failed'; END IF;
    END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'USER',p_user,CASE WHEN p_op='enroll' THEN 'term53_enrolled' ELSE 'term53_revoked' END,
        'user_credential',target,'SUCCESS',moment,p_request,jsonb_build_object('evidence_id',p_evidence,'profile','UTF8_NFC_V1'));
    IF clock_timestamp()>=deadline THEN RAISE EXCEPTION 'Terminal setup evidence expired'; END IF;
    RETURN '{"changed":true}'::jsonb;
END;
$body$;

CREATE FUNCTION faceaccess_api.begin_terminal_password(p_org bigint,p_device bigint,p_fingerprint bytea,p_certificate_until timestamptz,
    p_request uuid,p_attempt uuid,p_username text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE terminal jsonb; subject jsonb; credential record; uid bigint; verifier text; moment timestamptz; deadline timestamptz;
BEGIN
    IF (p_device>0 AND octet_length(p_fingerprint)=32 AND isfinite(p_certificate_until)
        AND p_request<>'00000000-0000-0000-0000-000000000000' AND length(p_username) BETWEEN 1 AND 100) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_attempt);
    terminal:=faceaccess_auth_internal.term53_terminal(p_org,p_device,p_fingerprint);
    moment:=clock_timestamp();
    IF terminal IS NULL OR moment>=p_certificate_until OR (
        SELECT count(*) FROM faceaccess.audit_log WHERE organization_id=p_org AND target_id=p_device
            AND action='term53_attempt' AND occurred_at>moment-interval '1 minute')>=12 THEN RETURN NULL; END IF;
    SELECT user_id INTO uid FROM faceaccess.app_user WHERE organization_id=p_org AND username=lower(btrim(p_username));
    subject:=faceaccess_auth_internal.term53_subject(p_org,uid,false);
    SELECT * INTO credential FROM faceaccess_auth_internal.term53_credential(p_org,uid);
    IF NOT FOUND OR subject IS NULL OR credential.deadline<=moment OR credential.locked>moment THEN
        subject:=NULL;
    ELSE
        SELECT secret_hash INTO verifier FROM faceaccess.user_credential WHERE organization_id=p_org AND credential_id=credential.id;
    END IF;
    deadline:=least(moment+interval '30 seconds',p_certificate_until,credential.deadline);
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'DEVICE','term53_attempt','device',p_device,'SUCCESS',moment,p_attempt,jsonb_build_object(
        'terminal_request',p_request,'terminal',terminal,'subject',subject,'credential',CASE WHEN subject IS NOT NULL THEN credential.id END,
        'credential_until',CASE WHEN subject IS NOT NULL THEN credential.deadline END,'certificate_until',p_certificate_until,
        'expires_at',deadline))
    ON CONFLICT DO NOTHING;
    IF NOT FOUND OR verifier IS NULL THEN RETURN NULL; END IF;
    RETURN jsonb_build_object('verifier',verifier);
END;
$body$;

CREATE FUNCTION faceaccess_api.finish_terminal_password(p_org bigint,p_device bigint,p_fingerprint bytea,p_certificate_until timestamptz,
    p_attempt uuid,p_passed boolean)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE receipt jsonb; credential record; uid bigint; moment timestamptz; deadline timestamptz; lifecycle text;
    valid boolean; attempt_count integer;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_attempt);
    SELECT metadata INTO receipt FROM faceaccess.audit_log WHERE organization_id=p_org AND target_id=p_device
        AND action='term53_attempt' AND request_id=p_attempt AND outcome='SUCCESS';
    IF NOT FOUND OR receipt->>'credential' IS NULL OR (receipt->>'certificate_until')::timestamptz IS DISTINCT FROM p_certificate_until
        OR EXISTS (SELECT FROM faceaccess.audit_log WHERE organization_id=p_org AND action='term53_result' AND request_id=p_attempt)
        THEN RETURN NULL; END IF;
    uid:=(receipt->'subject'->>'user')::bigint;
    PERFORM FROM faceaccess.app_user WHERE organization_id=p_org AND user_id=uid FOR UPDATE;
    SELECT * INTO credential FROM faceaccess_auth_internal.term53_credential(p_org,uid);
    moment:=clock_timestamp();
    valid:=(p_passed IS NOT NULL AND moment<(receipt->>'expires_at')::timestamptz
        AND faceaccess_auth_internal.term53_terminal(p_org,p_device,p_fingerprint)=receipt->'terminal'
        AND faceaccess_auth_internal.term53_subject(p_org,uid,false)=receipt->'subject'
        AND credential.id=(receipt->>'credential')::bigint
        AND credential.deadline IS NOT DISTINCT FROM (receipt->>'credential_until')::timestamptz
        AND (credential.deadline IS NULL OR moment<credential.deadline)
        AND (credential.locked IS NULL OR moment>=credential.locked)) IS TRUE;
    IF valid AND p_passed THEN
        UPDATE faceaccess.user_credential SET failed_attempts=0,locked_until=NULL,last_used_at=moment
            WHERE organization_id=p_org AND credential_id=credential.id RETURNING xmin::text INTO lifecycle;
        IF NOT FOUND THEN RAISE EXCEPTION 'Terminal verification state update failed'; END IF;
        deadline:=least(moment+interval '30 seconds',p_certificate_until,credential.deadline);
    ELSIF valid THEN
        SELECT CASE WHEN locked_until IS NOT NULL THEN 1 ELSE least(failed_attempts,4)+1 END INTO attempt_count
            FROM faceaccess.user_credential WHERE organization_id=p_org AND credential_id=credential.id;
        UPDATE faceaccess.user_credential SET failed_attempts=attempt_count,
            locked_until=CASE WHEN attempt_count>=5 THEN moment+interval '1 minute' END
            WHERE organization_id=p_org AND credential_id=credential.id;
    END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'DEVICE','term53_result','device',p_device,CASE WHEN deadline IS NULL THEN 'DENIED' ELSE 'SUCCESS' END,
        moment,p_attempt,CASE WHEN deadline IS NULL THEN '{"reason":"not_verified"}'::jsonb
        ELSE receipt || jsonb_build_object('expires_at',deadline,'credential_revision',lifecycle) END);
    IF deadline IS NULL THEN RETURN NULL; END IF;
    IF clock_timestamp()>=least(deadline,(receipt->>'expires_at')::timestamptz) THEN
        RAISE EXCEPTION 'Terminal verification deadline elapsed';
    END IF;
    RETURN jsonb_build_object('status','verified','attempt_id',p_attempt,'expires_at',deadline);
END;
$body$;

CREATE FUNCTION faceaccess_api.consume_terminal_password(p_org bigint,p_device bigint,p_fingerprint bytea,p_certificate_until timestamptz,
    p_attempt uuid,p_point bigint,p_request uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE receipt jsonb; moment timestamptz; uid bigint;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_attempt);
    SELECT metadata INTO receipt FROM faceaccess.audit_log WHERE organization_id=p_org AND target_id=p_device
        AND action='term53_result' AND request_id=p_attempt AND outcome='SUCCESS';
    IF NOT FOUND OR (receipt->>'terminal_request')::uuid IS DISTINCT FROM p_request
        OR (receipt->'terminal'->>'point')::bigint IS DISTINCT FROM p_point
        OR (receipt->>'certificate_until')::timestamptz IS DISTINCT FROM p_certificate_until THEN RETURN NULL; END IF;
    uid:=(receipt->'subject'->>'user')::bigint;
    PERFORM FROM faceaccess.app_user WHERE organization_id=p_org AND user_id=uid FOR UPDATE;
    moment:=clock_timestamp();
    IF (moment<(receipt->>'expires_at')::timestamptz
        AND faceaccess_auth_internal.term53_terminal(p_org,p_device,p_fingerprint)=receipt->'terminal'
        AND faceaccess_auth_internal.term53_subject(p_org,uid,false)=receipt->'subject'
        AND EXISTS (SELECT FROM faceaccess.user_credential c WHERE c.organization_id=p_org AND c.user_id=uid
            AND c.credential_id=(receipt->>'credential')::bigint AND c.credential_type='PASSWORD' AND c.revoked_at IS NULL
            AND c.xmin::text=receipt->>'credential_revision'
            AND (c.expires_at IS NULL OR moment<c.expires_at) AND (c.locked_until IS NULL OR moment>=c.locked_until))) IS NOT TRUE
        THEN RETURN NULL; END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'DEVICE','term53_consumed','device',p_device,'SUCCESS',moment,p_attempt,jsonb_build_object('point',p_point))
    ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF clock_timestamp()>=(receipt->>'expires_at')::timestamptz THEN RAISE EXCEPTION 'Terminal proof expired'; END IF;
    RETURN jsonb_build_object('organization_id',p_org,'user_id',uid,'credential_id',(receipt->>'credential')::bigint,
        'device_id',p_device,'access_point_id',p_point,'attempt_id',p_attempt);
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_auth_internal.term53_subject(bigint,bigint,boolean),
    faceaccess_auth_internal.term53_credential(bigint,bigint),faceaccess_auth_internal.term53_terminal(bigint,bigint,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.term53_subject(bigint,bigint,boolean),
    faceaccess_auth_internal.term53_credential(bigint,bigint) TO faceaccess_terminal_evidence_owner,faceaccess_terminal_setup_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.term53_terminal(bigint,bigint,bytea) TO faceaccess_terminal_verify_owner,faceaccess_terminal_proof_owner;

GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_terminal_evidence_owner;
REVOKE ALL ON FUNCTION faceaccess_api.record_terminal_password_evidence(bigint,bigint,uuid,text,double precision) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.record_terminal_password_evidence(bigint,bigint,uuid,text,double precision) TO faceaccess_terminal_evidence;
ALTER FUNCTION faceaccess_api.record_terminal_password_evidence(bigint,bigint,uuid,text,double precision) OWNER TO faceaccess_terminal_evidence_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_terminal_evidence_owner;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_terminal_setup_owner;
REVOKE ALL ON FUNCTION faceaccess_api.apply_terminal_password(bigint,bigint,uuid,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.apply_terminal_password(bigint,bigint,uuid,uuid,text,text) TO faceaccess_terminal_setup;
ALTER FUNCTION faceaccess_api.apply_terminal_password(bigint,bigint,uuid,uuid,text,text) OWNER TO faceaccess_terminal_setup_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_terminal_setup_owner;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_terminal_verify_owner;
REVOKE ALL ON FUNCTION faceaccess_api.begin_terminal_password(bigint,bigint,bytea,timestamptz,uuid,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.begin_terminal_password(bigint,bigint,bytea,timestamptz,uuid,uuid,text) TO faceaccess_terminal_verify;
ALTER FUNCTION faceaccess_api.begin_terminal_password(bigint,bigint,bytea,timestamptz,uuid,uuid,text) OWNER TO faceaccess_terminal_verify_owner;
REVOKE ALL ON FUNCTION faceaccess_api.finish_terminal_password(bigint,bigint,bytea,timestamptz,uuid,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.finish_terminal_password(bigint,bigint,bytea,timestamptz,uuid,boolean) TO faceaccess_terminal_verify;
ALTER FUNCTION faceaccess_api.finish_terminal_password(bigint,bigint,bytea,timestamptz,uuid,boolean) OWNER TO faceaccess_terminal_verify_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_terminal_verify_owner;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_terminal_proof_owner;
REVOKE ALL ON FUNCTION faceaccess_api.consume_terminal_password(bigint,bigint,bytea,timestamptz,uuid,bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.consume_terminal_password(bigint,bigint,bytea,timestamptz,uuid,bigint,uuid) TO faceaccess_terminal_proof;
ALTER FUNCTION faceaccess_api.consume_terminal_password(bigint,bigint,bytea,timestamptz,uuid,bigint,uuid) OWNER TO faceaccess_terminal_proof_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_terminal_proof_owner;
