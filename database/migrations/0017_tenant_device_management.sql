-- Step 51.1. All device authorization operations share the established tenant lock.
ALTER TABLE faceaccess.device ADD COLUMN revision bigint NOT NULL DEFAULT 1 CHECK (revision>0);
CREATE TRIGGER device_immutable_profile BEFORE UPDATE ON faceaccess.device
    FOR EACH ROW WHEN ((OLD.device_type,OLD.registered_at) IS DISTINCT FROM (NEW.device_type,NEW.registered_at)
        OR OLD.revoked_at IS NOT NULL AND (OLD.revoked_at IS DISTINCT FROM NEW.revoked_at OR NEW.is_active)
        OR OLD.certificate_fingerprint IS NOT NULL AND OLD.certificate_fingerprint IS DISTINCT FROM NEW.certificate_fingerprint)
    EXECUTE FUNCTION faceaccess.reject_identity_change();

CREATE TABLE faceaccess_auth_internal.device_enrollment (
    organization_id bigint NOT NULL,
    device_id bigint NOT NULL,
    access_point_id bigint NOT NULL,
    grant_id uuid NOT NULL,
    issuer_id bigint NOT NULL CHECK (issuer_id>0),
    issuer_session bigint NOT NULL CHECK (issuer_session>0),
    issuer_jwt_exp bigint NOT NULL CHECK (issuer_jwt_exp>0),
    fingerprint bytea NOT NULL CHECK (octet_length(fingerprint)=32),
    digest bytea CHECK (octet_length(digest)=32),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    closed_at timestamptz,
    state text NOT NULL DEFAULT 'OPEN',
    PRIMARY KEY (organization_id,grant_id),
    FOREIGN KEY (organization_id,device_id,access_point_id) REFERENCES faceaccess.device
        (organization_id,device_id,access_point_id) ON DELETE RESTRICT,
    CHECK (expires_at>created_at AND expires_at<=created_at+interval '5 minutes'),
    CHECK (closed_at IS NULL OR closed_at>=created_at),
    CHECK ((state='OPEN' AND closed_at IS NULL AND digest IS NOT NULL)
        OR (state IN ('CONSUMED','CANCELLED') AND closed_at IS NOT NULL AND digest IS NULL))
);
CREATE UNIQUE INDEX device_single_open_enrollment ON faceaccess_auth_internal.device_enrollment (organization_id,device_id)
    WHERE state='OPEN';
CREATE UNIQUE INDEX device_single_consumed_enrollment ON faceaccess_auth_internal.device_enrollment (organization_id,device_id)
    WHERE state='CONSUMED';
ALTER TABLE faceaccess_auth_internal.device_enrollment ENABLE ROW LEVEL SECURITY;
ALTER TABLE faceaccess_auth_internal.device_enrollment FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON faceaccess_auth_internal.device_enrollment AS RESTRICTIVE FOR ALL TO PUBLIC
    USING (organization_id=(SELECT faceaccess.current_tenant_id()))
    WITH CHECK (organization_id=(SELECT faceaccess.current_tenant_id()));

GRANT USAGE ON SCHEMA faceaccess,faceaccess_auth_internal,faceaccess_api TO faceaccess_device_admin_owner,faceaccess_device_identity_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_device_admin,faceaccess_device_identity;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess.set_tenant_context(bigint),
    faceaccess_auth_internal.enter_activation(bigint,uuid),
    faceaccess_auth_internal.valid_activation_audit(text,jsonb),
    faceaccess_auth_internal.entitlement_write_allowed(bigint,bigint,bigint,bigint,text) TO faceaccess_device_admin_owner,faceaccess_device_identity_owner;
SET LOCAL ROLE faceaccess_login_session_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.role_admin_live(bigint,bigint,bigint,bigint)
    TO faceaccess_device_admin_owner,faceaccess_device_identity_owner;
SET LOCAL ROLE faceaccess_owner;

GRANT SELECT (organization_id,device_id,access_point_id,device_type,is_active,revoked_at,revision,certificate_fingerprint)
    ON faceaccess.device TO faceaccess_device_admin_owner,faceaccess_device_identity_owner;
GRANT SELECT (name,serial_number,firmware_version,status,registered_at),
    INSERT (organization_id,access_point_id,device_type,name,serial_number,firmware_version),
    UPDATE (name,serial_number,firmware_version,is_active,revoked_at,revision) ON faceaccess.device TO faceaccess_device_admin_owner;
GRANT UPDATE (certificate_fingerprint,revision) ON faceaccess.device TO faceaccess_device_identity_owner;
CREATE POLICY device_step51_read ON faceaccess.device FOR SELECT TO faceaccess_device_admin_owner,faceaccess_device_identity_owner USING (true);
CREATE POLICY device_step51_register ON faceaccess.device FOR INSERT TO faceaccess_device_admin_owner
    WITH CHECK (is_active AND revoked_at IS NULL AND certificate_fingerprint IS NULL);
CREATE POLICY device_step51_admin_update ON faceaccess.device FOR UPDATE TO faceaccess_device_admin_owner
    USING (revoked_at IS NULL) WITH CHECK (true);
CREATE POLICY device_step51_identity_update ON faceaccess.device FOR UPDATE TO faceaccess_device_identity_owner
    USING (is_active AND revoked_at IS NULL AND certificate_fingerprint IS NULL)
    WITH CHECK (is_active AND revoked_at IS NULL AND certificate_fingerprint IS NOT NULL);

GRANT SELECT (organization_id,device_id,access_point_id,state,fingerprint) ON faceaccess_auth_internal.device_enrollment TO faceaccess_device_admin_owner,faceaccess_device_identity_owner;
GRANT SELECT (grant_id,issuer_id,issuer_session,issuer_jwt_exp,digest,expires_at)
    ON faceaccess_auth_internal.device_enrollment TO faceaccess_device_identity_owner;
GRANT INSERT (organization_id,device_id,access_point_id,grant_id,issuer_id,issuer_session,issuer_jwt_exp,fingerprint,digest,created_at,expires_at)
    ON faceaccess_auth_internal.device_enrollment TO faceaccess_device_admin_owner;
GRANT UPDATE (state,digest,closed_at) ON faceaccess_auth_internal.device_enrollment TO faceaccess_device_admin_owner,faceaccess_device_identity_owner;
CREATE POLICY device_step51_grant_read ON faceaccess_auth_internal.device_enrollment FOR SELECT TO faceaccess_device_admin_owner,faceaccess_device_identity_owner USING (true);
CREATE POLICY device_step51_grant_insert ON faceaccess_auth_internal.device_enrollment FOR INSERT TO faceaccess_device_admin_owner
    WITH CHECK (state='OPEN');
CREATE POLICY device_step51_grant_cancel ON faceaccess_auth_internal.device_enrollment FOR UPDATE TO faceaccess_device_admin_owner
    USING (state='OPEN') WITH CHECK (state='CANCELLED');
CREATE POLICY device_step51_grant_consume ON faceaccess_auth_internal.device_enrollment FOR UPDATE TO faceaccess_device_identity_owner
    USING (state='OPEN') WITH CHECK (state='CONSUMED');

GRANT SELECT (organization_id,is_active,deleted_at) ON faceaccess.organization TO faceaccess_device_admin_owner,faceaccess_device_identity_owner;
CREATE POLICY device_step51_facility_read ON faceaccess.organization FOR SELECT TO faceaccess_device_admin_owner,faceaccess_device_identity_owner USING (true);
GRANT SELECT (organization_id,location_id,is_active) ON faceaccess.location TO faceaccess_device_admin_owner,faceaccess_device_identity_owner;
CREATE POLICY device_step51_facility_read ON faceaccess.location FOR SELECT TO faceaccess_device_admin_owner,faceaccess_device_identity_owner USING (true);
GRANT SELECT (organization_id,zone_id,location_id,is_active) ON faceaccess.zone TO faceaccess_device_admin_owner,faceaccess_device_identity_owner;
CREATE POLICY device_step51_facility_read ON faceaccess.zone FOR SELECT TO faceaccess_device_admin_owner,faceaccess_device_identity_owner USING (true);
GRANT SELECT (organization_id,access_point_id,zone_id,is_active) ON faceaccess.access_point TO faceaccess_device_admin_owner,faceaccess_device_identity_owner;
CREATE POLICY device_step51_facility_read ON faceaccess.access_point FOR SELECT TO faceaccess_device_admin_owner,faceaccess_device_identity_owner USING (true);
GRANT SELECT (organization_id,device_id,access_point_id,access_log_id) ON faceaccess.access_log TO faceaccess_device_admin_owner;
CREATE POLICY device_step51_access_log_read ON faceaccess.access_log FOR SELECT TO faceaccess_device_admin_owner USING (true);
GRANT SELECT (organization_id,device_id,access_point_id,access_log_id,source,command_type,status,requested_at,acknowledged_at),
    UPDATE (status,completed_at) ON faceaccess.gate_command TO faceaccess_device_admin_owner;
CREATE POLICY device_step51_open_read ON faceaccess.gate_command FOR SELECT TO faceaccess_device_admin_owner
    USING (command_type='OPEN' AND status IN ('PENDING','CANCELLED') AND acknowledged_at IS NULL);
CREATE POLICY device_step51_open_cancel ON faceaccess.gate_command FOR UPDATE TO faceaccess_device_admin_owner
    USING (command_type='OPEN' AND status='PENDING' AND acknowledged_at IS NULL)
    WITH CHECK (command_type='OPEN' AND status='CANCELLED' AND acknowledged_at IS NULL);

GRANT SELECT (organization_id,action,request_id,outcome) ON faceaccess.audit_log TO faceaccess_device_admin_owner;
CREATE POLICY device_step51_audit_read ON faceaccess.audit_log FOR SELECT TO faceaccess_device_admin_owner
    USING (starts_with(action,'admin_device_'));
GRANT INSERT (organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    ON faceaccess.audit_log TO faceaccess_device_admin_owner,faceaccess_device_identity_owner;
CREATE POLICY device_step51_admin_audit ON faceaccess.audit_log FOR INSERT TO faceaccess_device_admin_owner
    WITH CHECK ((actor_type='USER' AND actor_user_id IS NOT NULL AND target_type='device' AND ip_address IS NULL AND
        action IN ('admin_device_register','admin_device_update','admin_device_authorize-enrollment','admin_device_retire','admin_device_read_denied') AND
        (outcome='DENIED' AND target_id IS NULL AND metadata='{"reason":"not_authorized"}'::jsonb
            OR outcome='SUCCESS' AND action<>'admin_device_read_denied' AND target_id>0
                AND metadata=jsonb_build_object('opens_cancelled',metadata->'opens_cancelled')
                AND metadata->>'opens_cancelled' ~ '^[0-9]{1,19}$'
                AND jsonb_typeof(metadata->'opens_cancelled')='number')) IS TRUE);
CREATE POLICY device_step51_identity_audit ON faceaccess.audit_log FOR INSERT TO faceaccess_device_identity_owner
    WITH CHECK ((actor_type='DEVICE' AND actor_user_id IS NULL AND target_type='device' AND ip_address IS NULL AND
        action='device_enrollment_consumed' AND outcome='SUCCESS' AND target_id>0 AND metadata='{}'::jsonb) IS TRUE);
CREATE POLICY device_step51_audit_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK ((NOT starts_with(action,'admin_device_') OR current_user='faceaccess_device_admin_owner')
        AND (action<>'device_enrollment_consumed' OR current_user='faceaccess_device_identity_owner'));
CREATE POLICY device_step51_audit_update_guard ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (NOT starts_with(action,'admin_device_') AND action<>'device_enrollment_consumed')
    WITH CHECK (NOT starts_with(action,'admin_device_') AND action<>'device_enrollment_consumed');
CREATE POLICY device_step51_audit_delete_guard ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (NOT starts_with(action,'admin_device_') AND action<>'device_enrollment_consumed');
CREATE UNIQUE INDEX device_step51_admin_success ON faceaccess.audit_log (organization_id,request_id)
    WHERE starts_with(action,'admin_device_') AND outcome='SUCCESS';
CREATE UNIQUE INDEX device_step51_enrollment_success ON faceaccess.audit_log (organization_id,target_id)
    WHERE action='device_enrollment_consumed';

CREATE FUNCTION faceaccess_auth_internal.device_point_active(p_org bigint,p_point bigint)
RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT EXISTS (
        SELECT FROM faceaccess.access_point p JOIN faceaccess.zone z USING (organization_id,zone_id)
        JOIN faceaccess.location l USING (organization_id,location_id) JOIN faceaccess.organization o USING (organization_id)
        WHERE p.organization_id=p_org AND p.access_point_id=p_point AND p.is_active AND z.is_active
            AND l.is_active AND o.is_active AND o.deleted_at IS NULL
    );
$body$;
CREATE FUNCTION faceaccess_auth_internal.device_rows(p_org bigint)
RETURNS TABLE (id bigint,point bigint,kind text,lifecycle text,payload jsonb)
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT d.device_id,d.access_point_id,d.device_type,s.lifecycle,
        jsonb_build_object('device_id',d.device_id,'access_point_id',d.access_point_id,'device_type',d.device_type,
            'name',d.name,'serial_number',d.serial_number,'firmware_version',d.firmware_version,'status',d.status,
            'lifecycle',s.lifecycle,'facility_active',faceaccess_auth_internal.device_point_active(p_org,d.access_point_id),
            'registered_at',d.registered_at,'revoked_at',d.revoked_at,'revision',d.revision)
    FROM faceaccess.device d CROSS JOIN LATERAL (SELECT CASE
        WHEN NOT d.is_active OR d.revoked_at IS NOT NULL THEN 'RETIRED'
        WHEN d.certificate_fingerprint IS NOT NULL AND EXISTS (
            SELECT FROM faceaccess_auth_internal.device_enrollment e WHERE e.organization_id=p_org AND e.device_id=d.device_id
                AND e.state='CONSUMED' AND e.fingerprint=d.certificate_fingerprint) THEN 'ENROLLED'
        ELSE 'PENDING' END AS lifecycle) s WHERE d.organization_id=p_org;
$body$;
CREATE FUNCTION faceaccess_auth_internal.device_admin_audit(p_org bigint,p_actor bigint,p_request uuid,p_action text,
    p_target bigint,p_opens bigint)
RETURNS void LANGUAGE sql SET search_path=pg_catalog,pg_temp AS $body$
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'USER',p_actor,p_action,'device',p_target,CASE WHEN p_target IS NULL THEN 'DENIED' ELSE 'SUCCESS' END,
        clock_timestamp(),p_request,CASE WHEN p_target IS NULL THEN '{"reason":"not_authorized"}'::jsonb
            ELSE jsonb_build_object('opens_cancelled',p_opens) END);
$body$;
CREATE FUNCTION faceaccess_api.admin_device_read(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,
    p_id bigint,p_after bigint,p_point bigint,p_type text,p_lifecycle text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE actor record; request uuid := gen_random_uuid(); result jsonb;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(p_org,request);
    SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF 'manage_devices'=ANY(actor.capabilities) THEN
        IF p_id IS NOT NULL THEN
            SELECT r.payload INTO result FROM faceaccess_auth_internal.device_rows(p_org) r WHERE r.id=p_id;
        ELSIF p_after>=0 AND (p_type IS NULL OR p_type IN ('TERMINAL','CAMERA','GATE_CONTROLLER','OBSTACLE_SENSOR','PASSAGE_SENSOR'))
            AND (p_lifecycle IS NULL OR p_lifecycle IN ('PENDING','ENROLLED','RETIRED')) THEN
            WITH page AS MATERIALIZED (
                SELECT r.id,r.payload FROM faceaccess_auth_internal.device_rows(p_org) r
                WHERE r.id>p_after AND (p_point IS NULL OR r.point=p_point)
                    AND (p_type IS NULL OR r.kind=p_type) AND (p_lifecycle IS NULL OR r.lifecycle=p_lifecycle)
                ORDER BY r.id LIMIT 51
            )
            SELECT jsonb_build_object('items',coalesce(jsonb_agg(payload ORDER BY id),'[]'::jsonb),
                'next_after',CASE WHEN (SELECT count(*) FROM page)>50 THEN max(id) END) INTO result
            FROM (SELECT * FROM page ORDER BY id LIMIT 50) visible;
        END IF;
    END IF;
    IF result IS NULL THEN
        PERFORM faceaccess_auth_internal.device_admin_audit(p_org,p_actor,request,'admin_device_read_denied',NULL,0);
    END IF;
    RETURN result;
END;
$body$;

CREATE FUNCTION faceaccess_api.admin_device_change(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,p_op text,
    p_request uuid,p_id bigint,p_revision bigint,p_point bigint,p_type text,p_name text,p_serial text,p_firmware text,
    p_fingerprint bytea,p_digest bytea)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE actor record; prior record; result jsonb; target bigint := p_id; moment timestamptz; deadline timestamptz; opens bigint := 0;
BEGIN
    IF p_request IS NULL OR p_request='00000000-0000-0000-0000-000000000000'
        OR (p_op IN ('register','update','authorize-enrollment','retire')) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_request);
    SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
    IF NOT FOUND THEN RETURN NULL; END IF;
    <<mutation>> BEGIN
        IF ('manage_devices'=ANY(actor.capabilities) AND clock_timestamp()<actor.verified_at+interval '5 minutes') IS NOT TRUE
            OR EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id=p_org AND a.request_id=p_request
                AND starts_with(a.action,'admin_device_') AND a.outcome='SUCCESS') THEN EXIT mutation; END IF;
        IF p_op IN ('register','update') AND (
            (length(p_name) BETWEEN 1 AND 100 AND p_name ~ '[^[:space:]]' AND p_name !~ '[[:cntrl:]]') IS NOT TRUE
            OR p_serial IS NOT NULL AND (length(p_serial) NOT BETWEEN 1 AND 100 OR p_serial !~ '[^[:space:]]' OR p_serial ~ '[[:cntrl:]]')
            OR p_firmware IS NOT NULL AND (length(p_firmware) NOT BETWEEN 1 AND 50 OR p_firmware !~ '[^[:space:]]' OR p_firmware ~ '[[:cntrl:]]')
        ) THEN EXIT mutation; END IF;
        IF p_op='register' THEN
            IF (p_type IN ('TERMINAL','CAMERA','GATE_CONTROLLER','OBSTACLE_SENSOR','PASSAGE_SENSOR')) IS NOT TRUE
                OR NOT faceaccess_auth_internal.device_point_active(p_org,p_point) THEN EXIT mutation; END IF;
            INSERT INTO faceaccess.device(organization_id,access_point_id,device_type,name,serial_number,firmware_version)
                VALUES(p_org,p_point,p_type,p_name,p_serial,p_firmware) RETURNING device_id INTO target;
        ELSE
            SELECT access_point_id,is_active,revoked_at,revision,certificate_fingerprint,registered_at,device_type INTO prior
                FROM faceaccess.device WHERE organization_id=p_org AND device_id=p_id;
            IF NOT FOUND OR prior.revision IS DISTINCT FROM p_revision OR prior.revoked_at IS NOT NULL THEN EXIT mutation; END IF;
            IF p_op<>'retire' AND (NOT prior.is_active OR NOT faceaccess_auth_internal.device_point_active(p_org,prior.access_point_id)) THEN
                EXIT mutation;
            END IF;
            moment := clock_timestamp();
            IF p_op='authorize-enrollment' THEN
                IF prior.certificate_fingerprint IS NOT NULL OR (octet_length(p_fingerprint)=32 AND octet_length(p_digest)=32) IS NOT TRUE
                    THEN EXIT mutation; END IF;
                deadline := least(moment+interval '5 minutes',actor.verified_at+interval '5 minutes',to_timestamp(p_exp));
                IF moment>=deadline THEN EXIT mutation; END IF;
                UPDATE faceaccess_auth_internal.device_enrollment SET state='CANCELLED',digest=NULL,closed_at=moment
                    WHERE organization_id=p_org AND device_id=p_id AND state='OPEN';
                INSERT INTO faceaccess_auth_internal.device_enrollment(organization_id,device_id,access_point_id,grant_id,issuer_id,
                    issuer_session,issuer_jwt_exp,fingerprint,digest,created_at,expires_at)
                    VALUES(p_org,p_id,prior.access_point_id,p_request,p_actor,p_sid,p_exp,p_fingerprint,p_digest,moment,deadline);
                UPDATE faceaccess.device SET revision=revision+1 WHERE organization_id=p_org AND device_id=p_id;
                result := jsonb_build_object('expires_at',deadline,'revision',prior.revision+1);
            ELSIF p_op='update' THEN
                UPDATE faceaccess.device SET name=p_name,serial_number=p_serial,firmware_version=p_firmware,revision=revision+1
                    WHERE organization_id=p_org AND device_id=p_id;
            ELSE
                UPDATE faceaccess.device SET is_active=false,revoked_at=greatest(moment,prior.registered_at+interval '1 microsecond'),
                    revision=revision+1 WHERE organization_id=p_org AND device_id=p_id;
                UPDATE faceaccess_auth_internal.device_enrollment SET state='CANCELLED',digest=NULL,closed_at=moment
                    WHERE organization_id=p_org AND device_id=p_id AND state='OPEN';
                UPDATE faceaccess.gate_command g SET status='CANCELLED',completed_at=greatest(moment,g.requested_at)
                    WHERE g.organization_id=p_org AND g.access_point_id=prior.access_point_id AND g.command_type='OPEN'
                        AND g.status='PENDING' AND g.acknowledged_at IS NULL AND (
                            prior.device_type='GATE_CONTROLLER' AND g.device_id=p_id
                            OR g.source='AUTOMATIC' AND EXISTS (
                                SELECT FROM faceaccess.access_log l WHERE l.organization_id=p_org AND l.access_point_id=g.access_point_id
                                    AND l.access_log_id=g.access_log_id AND l.device_id=p_id
                            )
                        );
                GET DIAGNOSTICS opens=ROW_COUNT;
            END IF;
        END IF;
        IF NOT faceaccess_auth_internal.entitlement_write_allowed(p_org,p_sid,p_actor,p_exp,'manage_devices')
            OR deadline IS NOT NULL AND clock_timestamp()>=deadline THEN RAISE EXCEPTION 'Device authorization expired'; END IF;
        IF p_op<>'authorize-enrollment' THEN
            SELECT r.payload INTO STRICT result FROM faceaccess_auth_internal.device_rows(p_org) r WHERE r.id=target;
        END IF;
    EXCEPTION WHEN unique_violation THEN
        result := NULL;
    END mutation;
    PERFORM faceaccess_auth_internal.device_admin_audit(p_org,p_actor,p_request,'admin_device_'||p_op,
        CASE WHEN result IS NOT NULL THEN target END,opens);
    RETURN result;
END;
$body$;

CREATE FUNCTION faceaccess_api.enroll_device(p_org bigint,p_device bigint,p_fingerprint bytea,p_cert_until timestamptz,p_digest bytea)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE grant_row record; moment timestamptz;
BEGIN
    IF (p_org>0 AND p_device>0 AND octet_length(p_fingerprint)=32 AND octet_length(p_digest)=32
        AND isfinite(p_cert_until)) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,gen_random_uuid());
    SELECT e.grant_id,e.issuer_id,e.issuer_session,e.issuer_jwt_exp,e.expires_at INTO grant_row
        FROM faceaccess_auth_internal.device_enrollment e JOIN faceaccess.device d USING (organization_id,device_id,access_point_id)
        WHERE e.organization_id=p_org AND e.device_id=p_device AND e.state='OPEN' AND e.digest=p_digest
            AND e.fingerprint=p_fingerprint AND d.is_active AND d.revoked_at IS NULL AND d.certificate_fingerprint IS NULL
            AND faceaccess_auth_internal.device_point_active(p_org,d.access_point_id);
    IF NOT FOUND OR NOT faceaccess_auth_internal.entitlement_write_allowed(
        p_org,grant_row.issuer_session,grant_row.issuer_id,grant_row.issuer_jwt_exp,'manage_devices') THEN RETURN NULL; END IF;
    moment := clock_timestamp();
    IF moment>=least(grant_row.expires_at,p_cert_until) THEN RETURN NULL; END IF;
    UPDATE faceaccess.device SET certificate_fingerprint=p_fingerprint,revision=revision+1
        WHERE organization_id=p_org AND device_id=p_device;
    IF NOT FOUND THEN RAISE EXCEPTION 'Device enrollment did not complete'; END IF;
    UPDATE faceaccess_auth_internal.device_enrollment SET state='CONSUMED',digest=NULL,closed_at=moment
        WHERE organization_id=p_org AND grant_id=grant_row.grant_id AND state='OPEN';
    IF NOT FOUND THEN RAISE EXCEPTION 'Device enrollment did not complete'; END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
        VALUES(p_org,'DEVICE','device_enrollment_consumed','device',p_device,'SUCCESS',moment,grant_row.grant_id,'{}');
    IF clock_timestamp()>=least(grant_row.expires_at,p_cert_until) OR NOT faceaccess_auth_internal.entitlement_write_allowed(
        p_org,grant_row.issuer_session,grant_row.issuer_id,grant_row.issuer_jwt_exp,'manage_devices') THEN
        RAISE EXCEPTION 'Device enrollment expired';
    END IF;
    RETURN '{"enrolled":true}'::jsonb;
END;
$body$;

CREATE FUNCTION faceaccess_api.verify_device(p_org bigint,p_device bigint,p_fingerprint bytea,p_cert_until timestamptz)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE result jsonb;
BEGIN
    IF (p_org>0 AND p_device>0 AND octet_length(p_fingerprint)=32 AND isfinite(p_cert_until)) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,gen_random_uuid());
    SELECT jsonb_build_object('organization_id',p_org,'device_id',d.device_id,'access_point_id',d.access_point_id,'device_type',d.device_type)
    INTO result FROM faceaccess.device d
    JOIN faceaccess_auth_internal.device_enrollment e USING (organization_id,device_id,access_point_id)
    WHERE d.organization_id=p_org AND d.device_id=p_device AND d.is_active AND d.revoked_at IS NULL
        AND d.certificate_fingerprint=p_fingerprint AND e.state='CONSUMED' AND e.fingerprint=p_fingerprint
        AND clock_timestamp()<p_cert_until AND faceaccess_auth_internal.device_point_active(p_org,d.access_point_id);
    RETURN result;
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_auth_internal.device_point_active(bigint,bigint),
    faceaccess_auth_internal.device_rows(bigint),faceaccess_auth_internal.device_admin_audit(bigint,bigint,uuid,text,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.device_point_active(bigint,bigint) TO faceaccess_device_admin_owner,faceaccess_device_identity_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.device_rows(bigint),
    faceaccess_auth_internal.device_admin_audit(bigint,bigint,uuid,text,bigint,bigint) TO faceaccess_device_admin_owner;

GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_device_admin_owner;
REVOKE ALL ON FUNCTION faceaccess_api.admin_device_read(bigint,bigint,bigint,bigint,bigint,bigint,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.admin_device_read(bigint,bigint,bigint,bigint,bigint,bigint,bigint,text,text) TO faceaccess_device_admin;
ALTER FUNCTION faceaccess_api.admin_device_read(bigint,bigint,bigint,bigint,bigint,bigint,bigint,text,text) OWNER TO faceaccess_device_admin_owner;
REVOKE ALL ON FUNCTION faceaccess_api.admin_device_change(bigint,bigint,bigint,bigint,text,uuid,bigint,bigint,bigint,text,text,text,text,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.admin_device_change(bigint,bigint,bigint,bigint,text,uuid,bigint,bigint,bigint,text,text,text,text,bytea,bytea) TO faceaccess_device_admin;
ALTER FUNCTION faceaccess_api.admin_device_change(bigint,bigint,bigint,bigint,text,uuid,bigint,bigint,bigint,text,text,text,text,bytea,bytea) OWNER TO faceaccess_device_admin_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_device_admin_owner;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_device_identity_owner;
REVOKE ALL ON FUNCTION faceaccess_api.enroll_device(bigint,bigint,bytea,timestamptz,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.enroll_device(bigint,bigint,bytea,timestamptz,bytea) TO faceaccess_device_identity;
ALTER FUNCTION faceaccess_api.enroll_device(bigint,bigint,bytea,timestamptz,bytea) OWNER TO faceaccess_device_identity_owner;
REVOKE ALL ON FUNCTION faceaccess_api.verify_device(bigint,bigint,bytea,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.verify_device(bigint,bigint,bytea,timestamptz) TO faceaccess_device_identity;
ALTER FUNCTION faceaccess_api.verify_device(bigint,bigint,bytea,timestamptz) OWNER TO faceaccess_device_identity_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_device_identity_owner;
