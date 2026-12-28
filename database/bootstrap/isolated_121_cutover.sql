-- Disposable rehearsal only. No default bootstrap or deployment grant.
BEGIN;
-- The verified disposable bootstrap administrator runs this inventory under
-- quiescence. Never infer a clean legacy inventory through filtered RLS.
DO $$
BEGIN
    IF current_database()<>'faceaccess_role_test' OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet
       OR inet_server_port()=5432 OR NOT EXISTS(SELECT FROM pg_roles WHERE rolname=current_user AND rolsuper) THEN
        RAISE EXCEPTION 'Wrong cutover authority';
    END IF;
    LOCK TABLE faceaccess.organization,faceaccess.auth_session,faceaccess.auth_refresh_token,
        faceaccess.gate_command,faceaccess.notification,faceaccess_auth_internal.device_enrollment,
        faceaccess_auth_internal.initial_admin_activation_flow IN SHARE ROW EXCLUSIVE MODE NOWAIT;
    IF EXISTS(SELECT FROM faceaccess.organization o LEFT JOIN lifecycle.state s ON s.org=o.organization_id
        WHERE s.org IS NULL OR s.phase<>CASE WHEN o.deleted_at IS NOT NULL THEN 'DELETED'
            WHEN o.is_active THEN 'ACTIVE' ELSE 'SUSPENDED' END)
        OR EXISTS(SELECT FROM faceaccess.auth_session WHERE revoked_at IS NULL)
        OR EXISTS(SELECT FROM faceaccess.auth_refresh_token WHERE revoked_at IS NULL)
        OR EXISTS(SELECT FROM faceaccess_auth_internal.device_enrollment WHERE state='OPEN')
        OR EXISTS(SELECT FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE closed_at IS NULL)
        OR EXISTS(SELECT FROM faceaccess.notification WHERE status IN ('PENDING','PROCESSING','RETRY'))
        OR EXISTS(SELECT FROM faceaccess.gate_command WHERE status IN ('PENDING','ACKNOWLEDGED')) THEN
        RAISE EXCEPTION 'Unreconciled legacy authority';
    END IF;
END $$;
SET LOCAL ROLE faceaccess_owner;
SET LOCAL search_path=pg_catalog;
DO $$
BEGIN
    IF current_database()<>'faceaccess_role_test' OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet
       OR inet_server_port()=5432 OR NOT EXISTS(SELECT FROM faceaccess.schema_migrations
           WHERE version=35 AND name='0035_isolated_lifecycle.sql') THEN
        RAISE EXCEPTION 'Wrong rehearsal target';
    END IF;
END $$;

GRANT CREATE ON SCHEMA lifecycle TO fa121_transition_owner,fa121_gateway_owner,fa121_supervisor_owner,fa121_reader_owner;
-- Pin credentials in the originating transaction. No worker can switch tenant
-- within that transaction. A receipt only rescinds authority for proof readers.
ALTER TABLE faceaccess.audit_log ADD COLUMN authority_revision bigint NOT NULL DEFAULT 0;
ALTER TABLE faceaccess.gate_command ADD COLUMN authority_revision bigint NOT NULL DEFAULT 0;
ALTER TABLE faceaccess.auth_session ADD COLUMN authority_revision bigint NOT NULL DEFAULT 0;
ALTER TABLE faceaccess.auth_refresh_token ADD COLUMN authority_revision bigint NOT NULL DEFAULT 0;
ALTER TABLE faceaccess.notification ADD COLUMN authority_revision bigint NOT NULL DEFAULT 0;
ALTER TABLE faceaccess_auth_internal.device_enrollment ADD COLUMN authority_revision bigint NOT NULL DEFAULT 0;
ALTER TABLE faceaccess_auth_internal.initial_admin_activation_flow ADD COLUMN authority_revision bigint NOT NULL DEFAULT 0;
-- Stop on old active credentials rather than silently stamping them at cutover.
-- First retire them in the quiesced migration window using existing trusted owners.

GRANT SELECT ON lifecycle.state TO fa121_transition_owner;
CREATE FUNCTION lifecycle.stamp() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp SET row_security=on AS $$
BEGIN
    SELECT revision INTO STRICT NEW.authority_revision FROM lifecycle.state
        WHERE org=NEW.organization_id AND phase='ACTIVE';
    IF current_setting('lifecycle.transaction',true) IS DISTINCT FROM pg_current_xact_id()::text||':'||NEW.organization_id::text
       OR current_setting('lifecycle.epoch',true) IS DISTINCT FROM NEW.authority_revision::text THEN
        RAISE EXCEPTION 'Unbound issuance' USING ERRCODE='42501';
    END IF;
    IF TG_TABLE_NAME='notification' AND NEW.authority_revision>1 THEN
        IF NEW.event_at<(SELECT since FROM lifecycle.state WHERE org=NEW.organization_id) THEN
            RETURN NULL;
        END IF;
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION lifecycle.stamp() FROM PUBLIC;
CREATE TRIGGER stamp_authority BEFORE INSERT ON faceaccess.audit_log FOR EACH ROW
    WHEN (NEW.action IN ('term53_attempt','term53_result','term53_evidence','bio52_evidence',
        'bio58_enrollment_evidence','admin_password_proved','op120_proved','initial_admin_enrollment_authorized'))
    EXECUTE FUNCTION lifecycle.stamp();
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['faceaccess.gate_command','faceaccess.auth_session','faceaccess.auth_refresh_token',
        'faceaccess.notification','faceaccess_auth_internal.device_enrollment',
        'faceaccess_auth_internal.initial_admin_activation_flow'] LOOP
        EXECUTE format('CREATE TRIGGER stamp_authority BEFORE INSERT ON %s FOR EACH ROW
            EXECUTE FUNCTION lifecycle.stamp()',t);
    END LOOP;
END $$;
ALTER FUNCTION lifecycle.stamp() OWNER TO fa121_transition_owner;
CREATE POLICY lifecycle_start ON faceaccess.gate_command AS RESTRICTIVE FOR SELECT TO faceaccess_gate_outcome_owner
    USING (command_type<>'OPEN' OR authority_revision::text=current_setting('lifecycle.epoch',true));
CREATE POLICY lifecycle_session ON faceaccess.auth_session AS RESTRICTIVE FOR SELECT TO faceaccess_login_session_owner
    USING (authority_revision::text=current_setting('lifecycle.epoch',true));
CREATE POLICY lifecycle_rotation ON faceaccess.auth_refresh_token AS RESTRICTIVE FOR SELECT TO faceaccess_login_session_owner
    USING (authority_revision::text=current_setting('lifecycle.epoch',true));
CREATE POLICY lifecycle_jobs ON faceaccess.notification AS RESTRICTIVE FOR SELECT TO faceaccess_notify_delivery_owner
    USING (authority_revision::text=current_setting('lifecycle.epoch',true)
        OR current_setting('lifecycle.outcome',true)=pg_current_xact_id_if_assigned()::text);
CREATE POLICY lifecycle_enroll ON faceaccess_auth_internal.device_enrollment AS RESTRICTIVE FOR SELECT TO faceaccess_device_identity_owner
    USING (state='CONSUMED' OR authority_revision::text=current_setting('lifecycle.epoch',true));
CREATE POLICY lifecycle_enrollment_proof ON faceaccess.audit_log AS RESTRICTIVE FOR SELECT TO faceaccess_enrollment_owner
    USING (action<>'initial_admin_enrollment_authorized' OR authority_revision::text=current_setting('lifecycle.epoch',true));

-- Only narrowed service identities may pin. No grants to PUBLIC, existing
-- migration logins, or new generic application roles.
DO $$
DECLARE worker name;
BEGIN
    FOR worker IN SELECT DISTINCT r.rolname FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) x
        JOIN pg_roles r ON r.oid=x.grantee
        WHERE p.pronamespace='faceaccess_api'::regnamespace AND x.grantee<>p.proowner
        AND r.rolname LIKE 'faceaccess\_%' AND NOT r.rolcanlogin AND NOT r.rolbypassrls
        AND r.rolname NOT IN ('faceaccess_provisioning','faceaccess_notify_receipts')
    LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA lifecycle TO %I',worker);
        SET LOCAL ROLE fa121_reader_owner;
        EXECUTE format('GRANT EXECUTE ON FUNCTION lifecycle.pin(bigint,bigint) TO %I',worker);
        SET LOCAL ROLE faceaccess_owner;
    END LOOP;
END $$;

-- Restrict historical evidence only in proof-consuming contexts. History
-- projections still see the original immutable rows.
CREATE POLICY proof_revision ON faceaccess.audit_log AS RESTRICTIVE FOR SELECT
    TO faceaccess_login_mfa_owner,faceaccess_terminal_verify_owner,faceaccess_terminal_setup_owner,
       faceaccess_terminal_proof_owner,faceaccess_access_decision_owner,faceaccess_bio_consent_owner,
       faceaccess_face_enrollment_owner
    USING (action NOT IN ('term53_attempt','term53_result','term53_evidence','bio52_evidence',
        'bio58_enrollment_evidence','admin_password_proved','op120_proved')
        OR authority_revision::text=current_setting('lifecycle.epoch',true)
           AND current_setting('lifecycle.transaction',true)=pg_current_xact_id_if_assigned()::text||':'||organization_id::text);

-- Installed only by the quiescent migration authority. Never let a stale
-- worker attach to a new generation by guessing a revision or setting a GUC.
CREATE TABLE lifecycle.worker_generation(
    org bigint REFERENCES lifecycle.state, principal oid NOT NULL, revision bigint NOT NULL CHECK(revision>0),
    PRIMARY KEY(org,principal)
);
ALTER TABLE lifecycle.worker_generation ENABLE ROW LEVEL SECURITY;
ALTER TABLE lifecycle.worker_generation FORCE ROW LEVEL SECURITY;
CREATE POLICY own_generation ON lifecycle.worker_generation FOR SELECT TO fa121_reader_owner
    USING (principal=session_user::regrole::oid AND org::text=current_setting('lifecycle.pin',true));
GRANT SELECT ON lifecycle.worker_generation TO fa121_reader_owner;

-- A caller-supplied transaction setting is never sufficient. Compare the
-- generation with the protected state after the advisory wait on every use.
CREATE POLICY check_live ON lifecycle.state FOR SELECT TO fa121_reader_owner
    USING (org=faceaccess.current_tenant_id());
SET LOCAL ROLE fa121_reader_owner;
CREATE FUNCTION lifecycle.current_generation(o bigint) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on AS $$
    SELECT EXISTS (SELECT FROM lifecycle.state JOIN lifecycle.worker_generation USING(org,revision)
        WHERE org=o AND phase='ACTIVE' AND o=faceaccess.current_tenant_id()
          AND revision::text=current_setting('lifecycle.epoch',true));
$$;
REVOKE ALL ON FUNCTION lifecycle.current_generation(bigint) FROM PUBLIC;
SET LOCAL ROLE faceaccess_owner;
DO $$
DECLARE owner_name name;
BEGIN
    FOR owner_name IN SELECT DISTINCT pg_get_userbyid(p.proowner) FROM pg_proc p
        WHERE p.pronamespace IN ('faceaccess_api'::regnamespace,'faceaccess_auth_internal'::regnamespace)
          AND p.prosecdef AND p.proowner<>'faceaccess_owner'::regrole LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA lifecycle TO %I',owner_name);
        SET LOCAL ROLE fa121_reader_owner;
        EXECUTE format('GRANT EXECUTE ON FUNCTION lifecycle.current_generation(bigint) TO %I',owner_name);
        SET LOCAL ROLE faceaccess_owner;
    END LOOP;
END $$;

-- Enforce worker generation in the common locked application entry. The
-- verified provider receipt is reconciliation, never issuance.
CREATE OR REPLACE FUNCTION faceaccess_auth_internal.enter_activation(p_org bigint,p_id uuid)
RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF p_org IS NULL OR p_org<=0 OR p_id IS NULL OR p_id='00000000-0000-0000-0000-000000000000'
       OR current_setting('transaction_isolation')<>'read committed' OR faceaccess.current_tenant_id() IS NOT NULL THEN
        RAISE EXCEPTION 'Invalid authority' USING ERRCODE='42501';
    END IF;
    PERFORM pg_advisory_xact_lock(p_org);
    PERFORM faceaccess.set_tenant_context(p_org);
    IF current_user='faceaccess_notify_receipts_owner' THEN RETURN; END IF;
    IF current_user='faceaccess_notify_delivery_owner' AND pg_has_role(session_user,'fa121_gateway','USAGE')
       AND current_setting('lifecycle.outcome',true)=pg_current_xact_id()::text THEN RETURN; END IF;
    IF current_setting('lifecycle.transaction',true) IS DISTINCT FROM pg_current_xact_id()::text||':'||p_org::text
       OR NOT lifecycle.current_generation(p_org) THEN
        RAISE EXCEPTION 'Unversioned worker' USING ERRCODE='42501';
    END IF;
END $$;

SET LOCAL ROLE fa121_reader_owner;
CREATE OR REPLACE FUNCTION lifecycle.pin(o bigint,expected bigint) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET lock_timeout='1s' AS $$
DECLARE n bigint;
BEGIN
    IF o IS NULL OR o<=0 OR expected IS NULL OR current_setting('transaction_isolation')<>'read committed'
       OR faceaccess.current_tenant_id() IS NOT NULL THEN
        RAISE EXCEPTION 'Invalid lifecycle context' USING ERRCODE='42501';
    END IF;
    IF nullif(current_setting('lifecycle.pin',true),'') IS NOT NULL
       AND current_setting('lifecycle.pin',true)<>o::text THEN
        RAISE EXCEPTION 'Conflicting lifecycle tenant' USING ERRCODE='42501';
    END IF;
    PERFORM pg_advisory_xact_lock(o);
    PERFORM set_config('lifecycle.pin',o::text,true);
    SELECT revision INTO n FROM lifecycle.state JOIN lifecycle.worker_generation USING(org,revision)
        WHERE org=o AND phase='ACTIVE' AND revision=expected;
    IF n IS NULL THEN RAISE EXCEPTION 'Authority unavailable' USING ERRCODE='42501'; END IF;
    PERFORM set_config('lifecycle.epoch',n::text,true);
    PERFORM set_config('lifecycle.transaction',pg_current_xact_id()::text||':'||o::text,true);
    RETURN n;
END $$;
SET LOCAL ROLE faceaccess_owner;

GRANT SELECT(organization_id,revoked_at),UPDATE(revoked_at,revocation_reason) ON faceaccess.auth_session TO fa121_transition_owner;
GRANT SELECT(organization_id,revoked_at),UPDATE(revoked_at) ON faceaccess.auth_refresh_token TO fa121_transition_owner;
GRANT SELECT(organization_id,gate_command_id,status,command_type),UPDATE(status,completed_at) ON faceaccess.gate_command TO fa121_transition_owner;
GRANT SELECT(organization_id,state),UPDATE(state,digest,closed_at) ON faceaccess_auth_internal.device_enrollment TO fa121_transition_owner;
GRANT SELECT(organization_id,version,closed_at),UPDATE(state,version,closed_at,close_reason,challenge_digest,
    handle_digest,claim_id,claim_kind,claim_expires_at) ON faceaccess_auth_internal.initial_admin_activation_flow TO fa121_transition_owner;
GRANT SELECT(organization_id,credential_type,mfa_enrolled_at,revoked_at),UPDATE(revoked_at)
    ON faceaccess.user_credential TO fa121_transition_owner;
GRANT SELECT(organization_id,status,last_error_code),UPDATE(status,cancelled_at,claim_id,claimed_until,next_attempt_at)
    ON faceaccess.notification TO fa121_transition_owner;
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['faceaccess.auth_session','faceaccess.auth_refresh_token','faceaccess.gate_command',
        'faceaccess_auth_internal.device_enrollment','faceaccess_auth_internal.initial_admin_activation_flow',
        'faceaccess.user_credential','faceaccess.notification'] LOOP
        EXECUTE format('CREATE POLICY lifecycle_read ON %s FOR SELECT TO fa121_transition_owner USING(true)',t);
        EXECUTE format('CREATE POLICY lifecycle_invalidate ON %s FOR UPDATE TO fa121_transition_owner USING(true) WITH CHECK(true)',t);
    END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.valid_activation_audit(text,jsonb) TO fa121_transition_owner;
GRANT INSERT(organization_id,actor_type,action,target_type,target_id,outcome,request_id,metadata)
    ON faceaccess.audit_log TO fa121_transition_owner;
-- Keep the outcome channel live until an already-started movement is
-- reconciled. An unstarted acknowledgement cannot bypass the revision fence.
GRANT SELECT(organization_id,target_id,action) ON faceaccess.audit_log TO fa121_transition_owner;
CREATE POLICY platform_started ON faceaccess.audit_log FOR SELECT TO fa121_transition_owner
    USING (action='step64_simulation_start' AND organization_id=faceaccess.current_tenant_id());
CREATE POLICY platform_audit ON faceaccess.audit_log FOR INSERT TO fa121_transition_owner
    WITH CHECK (actor_type='SYSTEM' AND action IN ('org121_draining','org121_suspended','org121_active','org121_deleted')
        AND target_type='organization' AND target_id=organization_id AND outcome='SUCCESS' AND request_id IS NOT NULL);
CREATE POLICY platform_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (NOT starts_with(action,'org121_') OR current_user='fa121_transition_owner');
CREATE POLICY platform_keep ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC USING(NOT starts_with(action,'org121_'));
CREATE POLICY platform_fixed ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING(NOT starts_with(action,'org121_')) WITH CHECK(NOT starts_with(action,'org121_'));
CREATE UNIQUE INDEX platform_request ON faceaccess.audit_log(organization_id,request_id,action)
    WHERE starts_with(action,'org121_');

SET LOCAL ROLE fa121_transition_owner;
CREATE FUNCTION lifecycle.status(o bigint,r uuid) RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp SET row_security=on SET lock_timeout='500ms' AS $$
BEGIN
    PERFORM faceaccess.set_tenant_context(o);
    RETURN (SELECT target FROM lifecycle.approval WHERE org=o AND request=r);
END $$;

CREATE FUNCTION lifecycle.change(o bigint,r uuid,v bigint,op text,who uuid,peer uuid,
    digest bytea,until_at timestamptz,finish boolean) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp SET row_security=on SET lock_timeout='500ms' AS $$
DECLARE s lifecycle.state%ROWTYPE; dest text; moment timestamptz; next_revision bigint;
BEGIN
    IF current_setting('transaction_isolation')<>'read committed' THEN RETURN false; END IF;
    PERFORM pg_advisory_xact_lock(o);
    PERFORM faceaccess.set_tenant_context(o);
    SELECT * INTO STRICT s FROM lifecycle.state WHERE org=o FOR UPDATE;
    moment:=clock_timestamp();
    IF (who<>peer AND until_at>moment AND until_at<=moment+interval '60 seconds' AND v>0
        AND r<>'00000000-0000-0000-0000-000000000000' AND finish IS NOT NULL) IS NOT TRUE
        OR EXISTS(SELECT FROM faceaccess.gate_command WHERE organization_id=o AND command_type IN ('STOP','CLOSE')
             AND status IN ('PENDING','ACKNOWLEDGED'))
        OR EXISTS(SELECT FROM faceaccess.gate_command g JOIN faceaccess.audit_log a
               ON a.organization_id=g.organization_id AND a.target_id=g.gate_command_id
               AND a.action='step64_simulation_start'
             WHERE g.organization_id=o AND g.command_type='OPEN' AND g.status='ACKNOWLEDGED')
        THEN RETURN false; END IF;
    IF finish THEN
        IF (s.phase='DRAINING' AND s.pending=r AND op='suspend' AND s.revision=v+1 AND moment<s.deadline) IS NOT TRUE
            OR EXISTS(SELECT FROM lifecycle.admission WHERE org=o AND NOT exited) THEN RETURN false; END IF;
        UPDATE lifecycle.approval SET target='SUSPENDED' WHERE org=o AND request=r AND target='DRAINING'
            AND actor=who AND reviewer=peer AND binding=digest AND expires=until_at;
        IF NOT FOUND THEN RETURN false; END IF;
        dest:='SUSPENDED';
    ELSE
        IF s.revision IS DISTINCT FROM v THEN RETURN false; END IF;
        dest:=CASE WHEN op='suspend' AND (s.phase='ACTIVE' OR s.phase='DRAINING' AND moment>=s.deadline) THEN 'DRAINING'
            WHEN op='reactivate' AND s.phase='SUSPENDED' THEN 'ACTIVE'
            WHEN op='delete' AND s.phase='SUSPENDED' THEN 'DELETED' END;
        IF dest IS NULL THEN RETURN false; END IF;
        INSERT INTO lifecycle.approval VALUES(o,r,who,peer,digest,until_at,dest) ON CONFLICT DO NOTHING;
        IF NOT FOUND THEN RETURN false; END IF;
    END IF;
    next_revision:=v+1;
    IF dest='DRAINING' THEN
        UPDATE faceaccess.gate_command SET status='CANCELLED',completed_at=moment
            WHERE organization_id=o AND status='PENDING' AND command_type='OPEN';
        UPDATE faceaccess.auth_session SET revoked_at=moment,revocation_reason='identity_changed'
            WHERE organization_id=o AND revoked_at IS NULL;
        UPDATE faceaccess.auth_refresh_token SET revoked_at=moment WHERE organization_id=o AND revoked_at IS NULL;
        UPDATE faceaccess_auth_internal.device_enrollment SET state='CANCELLED',closed_at=moment,digest=NULL
            WHERE organization_id=o AND state='OPEN';
        UPDATE faceaccess_auth_internal.initial_admin_activation_flow SET state='CANCELLED',version=version+1,
            closed_at=moment,close_reason='PLATFORM_HOLD',challenge_digest=NULL,handle_digest=NULL,
            claim_id=NULL,claim_kind=NULL,claim_expires_at=NULL WHERE organization_id=o AND closed_at IS NULL;
        UPDATE faceaccess.user_credential SET revoked_at=moment WHERE organization_id=o AND credential_type='TOTP'
            AND mfa_enrolled_at IS NULL AND revoked_at IS NULL;
        UPDATE faceaccess.notification SET status='CANCELLED',cancelled_at=moment,claim_id=NULL,claimed_until=NULL,
            next_attempt_at=NULL WHERE organization_id=o AND status IN ('PENDING','RETRY','PROCESSING')
            AND last_error_code IS DISTINCT FROM 'HANDOFF_STARTED';
    END IF;
    UPDATE lifecycle.state SET phase=dest,revision=next_revision,since=moment,
        pending=CASE WHEN dest='DRAINING' THEN r END,
        deadline=CASE WHEN dest='DRAINING' THEN moment+interval '15 seconds' END WHERE org=o;
    UPDATE faceaccess.organization SET is_active=dest='ACTIVE',updated_at=moment,
        deleted_at=CASE WHEN dest='DELETED' THEN moment END WHERE organization_id=o AND deleted_at IS NULL
        AND is_active=(s.phase='ACTIVE');
    IF NOT FOUND THEN RAISE EXCEPTION 'Conflicting state'; END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,request_id,metadata)
        VALUES(o,'SYSTEM','org121_'||lower(dest),'organization',o,'SUCCESS',r,
        jsonb_build_object('actor',who,'reviewer',peer,'revision',next_revision,'reason',
            CASE op WHEN 'suspend' THEN 'security_hold' WHEN 'reactivate' THEN 'hold_cleared' ELSE 'tenant_closed' END));
    IF clock_timestamp()>=until_at OR finish AND clock_timestamp()>=s.deadline THEN
        RAISE EXCEPTION 'Deadline exceeded';
    END IF;
    RETURN true;
END $$;
REVOKE ALL ON FUNCTION lifecycle.change(bigint,uuid,bigint,text,uuid,uuid,bytea,timestamptz,boolean),
    lifecycle.status(bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lifecycle.change(bigint,uuid,bigint,text,uuid,uuid,bytea,timestamptz,boolean),
    lifecycle.status(bigint,uuid) TO fa121_transition;
SET LOCAL ROLE faceaccess_owner;
-- Only the gateway owner can prepare and finish. Both public signatures
-- disappear from the legacy claim worker in one transaction.
SET LOCAL ROLE faceaccess_notify_delivery_owner;
REVOKE EXECUTE ON FUNCTION faceaccess_api.prepare_notification(bigint,bigint,uuid,text,text),
    faceaccess_api.prepare_notification(bigint,bigint,uuid,text,text,integer),
    faceaccess_api.finish_notification(bigint,bigint,uuid,text,text) FROM faceaccess_notify_delivery;
GRANT EXECUTE ON FUNCTION faceaccess_api.prepare_notification(bigint,bigint,uuid,text,text,integer),
    faceaccess_api.finish_notification(bigint,bigint,uuid,text,text) TO fa121_gateway_owner;
SET LOCAL ROLE faceaccess_notify_verify_owner;
REVOKE EXECUTE ON FUNCTION faceaccess_api.notification_destination(bigint,bigint,text) FROM faceaccess_notify_verify;
GRANT EXECUTE ON FUNCTION faceaccess_api.notification_destination(bigint,bigint,text) TO fa121_gateway_owner;
SET LOCAL ROLE faceaccess_owner;
GRANT SELECT(organization_id,notification_id,event_at,event_type) ON faceaccess.notification TO fa121_gateway_owner;
CREATE POLICY gateway_event ON faceaccess.notification FOR SELECT TO fa121_gateway_owner USING(true);
CREATE POLICY retry_state ON lifecycle.state FOR SELECT TO fa121_gateway_owner
    USING (org::text=current_setting('lifecycle.retry_org',true));
CREATE POLICY retry_attempt ON lifecycle.admission FOR SELECT TO fa121_gateway_owner
    USING (org::text=current_setting('lifecycle.retry_org',true));
SET LOCAL ROLE fa121_gateway_owner;
CREATE FUNCTION lifecycle.retry_active(o bigint,a uuid) RETURNS boolean LANGUAGE plpgsql
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM set_config('lifecycle.retry_org',o::text,true);
    RETURN EXISTS(SELECT FROM lifecycle.state s JOIN lifecycle.admission x USING(org)
        WHERE s.org=o AND s.phase='ACTIVE' AND x.revision=s.revision AND x.attempt=a);
END $$;
REVOKE ALL ON FUNCTION lifecycle.retry_active(bigint,uuid) FROM PUBLIC;
CREATE FUNCTION lifecycle.admit(o bigint,v bigint,j bigint,a uuid,i uuid,email text,wa text,lead integer)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on AS $$
DECLARE prepared jsonb;
BEGIN
    PERFORM lifecycle.pin(o,v);
    prepared:=faceaccess_api.prepare_notification(o,j,a,email,wa,lead);
    IF prepared IS NULL THEN RETURN NULL; END IF;
    IF NOT EXISTS(SELECT FROM faceaccess.notification n JOIN lifecycle.state s ON n.organization_id=s.org
        WHERE n.organization_id=o AND n.notification_id=j AND s.revision=v AND (v=1 OR n.event_at>=s.since)) THEN
        RAISE EXCEPTION 'Stale notification source';
    END IF;
    INSERT INTO lifecycle.admission(org,revision,job,attempt,incarnation,correlation)
        VALUES(o,v,j,a,i,prepared->>'correlation');
    RETURN prepared;
END $$;

CREATE FUNCTION lifecycle.challenge(o bigint,v bigint,u bigint,ch text,a uuid,i uuid,until_at timestamptz)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on AS $$
DECLARE dest jsonb;
BEGIN
    PERFORM lifecycle.pin(o,v);
    dest:=faceaccess_api.notification_destination(o,u,ch);
    IF dest IS NULL OR until_at IS NULL OR until_at<=clock_timestamp()
       OR until_at>clock_timestamp()+interval '5 minutes' THEN RETURN NULL; END IF;
    INSERT INTO lifecycle.admission(org,revision,attempt,incarnation,correlation) VALUES(o,v,a,i,a::text);
    RETURN dest;
END $$;

CREATE FUNCTION lifecycle.outcome(o bigint,a uuid,i uuid,j bigint,result text,message text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(o);
    -- Acknowledgement is allowed during draining. Never put revoked work back on the queue.
    PERFORM set_config('lifecycle.outcome',pg_current_xact_id()::text,true);
    IF j IS NOT NULL THEN
        IF result='RETRY' AND NOT lifecycle.retry_active(o,a) THEN result:='UNKNOWN'; END IF;
        IF faceaccess_api.finish_notification(o,j,a,result,message) IS NULL THEN result:='UNKNOWN'; END IF;
    ELSE
        PERFORM faceaccess.set_tenant_context(o);
    END IF;
    UPDATE lifecycle.admission SET outcome=result WHERE org=o AND attempt=a AND incarnation=i
        AND job IS NOT DISTINCT FROM j AND outcome IS NULL AND NOT exited AND result IS NOT NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'Invalid sender outcome'; END IF;
    RETURN true;
END $$;
REVOKE ALL ON FUNCTION lifecycle.admit(bigint,bigint,bigint,uuid,uuid,text,text,integer),
    lifecycle.challenge(bigint,bigint,bigint,text,uuid,uuid,timestamptz),
    lifecycle.outcome(bigint,uuid,uuid,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lifecycle.admit(bigint,bigint,bigint,uuid,uuid,text,text,integer),
    lifecycle.challenge(bigint,bigint,bigint,text,uuid,uuid,timestamptz),
    lifecycle.outcome(bigint,uuid,uuid,bigint,text,text) TO fa121_gateway;
SET LOCAL ROLE faceaccess_owner;
GRANT SELECT(outcome) ON lifecycle.admission TO fa121_supervisor_owner;
SET LOCAL ROLE fa121_supervisor_owner;
CREATE FUNCTION lifecycle.exited(o bigint,i uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(o);
    PERFORM faceaccess.set_tenant_context(o);
    UPDATE lifecycle.admission SET exited=true WHERE org=o AND incarnation=i AND outcome IS NOT NULL AND NOT exited;
    RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION lifecycle.exited(bigint,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lifecycle.exited(bigint,uuid) TO fa121_supervisor;
SET LOCAL ROLE faceaccess_owner;
REVOKE CREATE ON SCHEMA lifecycle FROM fa121_transition_owner,fa121_reader_owner,fa121_gateway_owner,fa121_supervisor_owner;
COMMIT;
