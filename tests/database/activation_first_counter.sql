\set ON_ERROR_STOP on
DO $guard$
BEGIN
    IF current_database() <> 'faceaccess_role_test' OR current_setting('server_version_num') <> '170012'
        OR current_setting('data_directory') NOT LIKE '%faceaccess-pg-test-%' THEN
        RAISE EXCEPTION 'A09 requires the disposable PostgreSQL 17.12 harness';
    END IF;
END;
$guard$;

-- Reuse the actual provision, enrollment, challenge, password and pending-factor
-- entry points tested in A05–A08. Synthetic verifier inputs exercise the DB
-- finalization contract; the actual password/TOTP library tests already passed.
SELECT gen_random_uuid() AS prov,gen_random_uuid() AS approval,gen_random_uuid() AS flow,gen_random_uuid() AS factor_uuid \gset a_
SET ROLE faceaccess_provisioning;
SELECT * FROM faceaccess_api.provision_organization(
    'Counter fixture a','a09-counter-a','Synthetic','Test','Admin','admin',:'a_prov') \gset a_
SELECT faceaccess_api.authorize_initial_admin_enrollment(:a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval');
RESET ROLE;
SET ROLE faceaccess_authentication;
SELECT faceaccess_api.enroll_initial_admin_password(
    :a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval',
    '$argon2id$v=19$m=19456,t=2,p=1$'||repeat('A',22)||'$'||repeat('A',43));
RESET ROLE;
SET ROLE faceaccess_activation_approval;
SELECT code AS issue_code FROM faceaccess_api.issue_initial_admin_activation(
    :a_organization_id,:'a_flow',:a_administrator_user_id,:'a_prov',:'a_approval',
    decode(repeat('aa',32),'hex'),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),NULL,NULL) \gset a_
SELECT code AS redeem_code FROM faceaccess_api.redeem_initial_admin_activation(
    :a_organization_id,:'a_flow',decode(repeat('aa',32),'hex'),decode(repeat('bb',32),'hex')) \gset a_
RESET ROLE;
SET ROLE faceaccess_admin_password_verifier;
SELECT code AS password_claim_code,claim_id AS password_claim,version AS password_version,password_credential_id AS password_id
    FROM faceaccess_api.claim_initial_admin_password(:a_organization_id,:'a_flow',decode(repeat('bb',32),'hex')) \gset a_
SELECT code AS password_result_code FROM faceaccess_api.record_initial_admin_password_verified(
    :a_organization_id,:'a_flow',decode(repeat('bb',32),'hex'),:a_password_version,:'a_password_claim',:a_password_id,decode(repeat('cc',32),'hex')) \gset a_
RESET ROLE;
SET ROLE faceaccess_admin_mfa_verifier;
SELECT code AS setup_code,claim_id AS setup_claim,version AS setup_version
    FROM faceaccess_api.claim_initial_admin_totp_setup(:a_organization_id,:'a_flow',decode(repeat('cc',32),'hex')) \gset a_
SELECT code AS store_code,factor_credential_id AS factor_id
    FROM faceaccess_api.store_initial_admin_totp(
        :a_organization_id,:'a_flow',decode(repeat('cc',32),'hex'),:a_setup_version,:'a_setup_claim',:'a_factor_uuid',
        decode('010100000001'||repeat('00',49),'hex'),'fixture-key-a') \gset a_
SELECT code AS verify_code,claim_id AS verify_claim,version AS verify_version
    FROM faceaccess_api.claim_initial_admin_totp_verification(:a_organization_id,:'a_flow',decode(repeat('cc',32),'hex')) \gset a_
RESET ROLE;
SELECT gen_random_uuid() AS prov,gen_random_uuid() AS approval,gen_random_uuid() AS flow,gen_random_uuid() AS factor_uuid \gset b_
SET ROLE faceaccess_provisioning;
SELECT * FROM faceaccess_api.provision_organization(
    'Counter fixture b','a09-counter-b','Synthetic','Test','Admin','admin',:'b_prov') \gset b_
SELECT faceaccess_api.authorize_initial_admin_enrollment(:b_organization_id,:b_administrator_user_id,:'b_prov',:'b_approval');
RESET ROLE;
SET ROLE faceaccess_authentication;
SELECT faceaccess_api.enroll_initial_admin_password(
    :b_organization_id,:b_administrator_user_id,:'b_prov',:'b_approval',
    '$argon2id$v=19$m=19456,t=2,p=1$'||repeat('A',22)||'$'||repeat('A',43));
RESET ROLE;
SET ROLE faceaccess_activation_approval;
SELECT code AS issue_code FROM faceaccess_api.issue_initial_admin_activation(
    :b_organization_id,:'b_flow',:b_administrator_user_id,:'b_prov',:'b_approval',
    decode(repeat('aa',32),'hex'),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),NULL,NULL) \gset b_
SELECT code AS redeem_code FROM faceaccess_api.redeem_initial_admin_activation(
    :b_organization_id,:'b_flow',decode(repeat('aa',32),'hex'),decode(repeat('dd',32),'hex')) \gset b_
RESET ROLE;
SET ROLE faceaccess_admin_password_verifier;
SELECT code AS password_claim_code,claim_id AS password_claim,version AS password_version,password_credential_id AS password_id
    FROM faceaccess_api.claim_initial_admin_password(:b_organization_id,:'b_flow',decode(repeat('dd',32),'hex')) \gset b_
SELECT code AS password_result_code FROM faceaccess_api.record_initial_admin_password_verified(
    :b_organization_id,:'b_flow',decode(repeat('dd',32),'hex'),:b_password_version,:'b_password_claim',:b_password_id,decode(repeat('ee',32),'hex')) \gset b_
RESET ROLE;
SET ROLE faceaccess_admin_mfa_verifier;
SELECT code AS setup_code,claim_id AS setup_claim,version AS setup_version
    FROM faceaccess_api.claim_initial_admin_totp_setup(:b_organization_id,:'b_flow',decode(repeat('ee',32),'hex')) \gset b_
SELECT code AS store_code,factor_credential_id AS factor_id
    FROM faceaccess_api.store_initial_admin_totp(
        :b_organization_id,:'b_flow',decode(repeat('ee',32),'hex'),:b_setup_version,:'b_setup_claim',:'b_factor_uuid',
        decode('010100000001'||repeat('11',49),'hex'),'fixture-key-b') \gset b_
SELECT code AS verify_code,claim_id AS verify_claim,version AS verify_version
    FROM faceaccess_api.claim_initial_admin_totp_verification(:b_organization_id,:'b_flow',decode(repeat('ee',32),'hex')) \gset b_
RESET ROLE;

SELECT set_config('test.a09_a_org',:'a_organization_id',false),
    set_config('test.a09_a_flow',:'a_flow',false),
    set_config('test.a09_b_org',:'b_organization_id',false),
    set_config('test.a09_b_flow',:'b_flow',false),
    set_config('test.a09_a_verify_code',:'a_verify_code',false),
    set_config('test.a09_b_verify_code',:'b_verify_code',false) \gset
DO $fixture$
BEGIN
    IF current_setting('test.a09_a_verify_code') <> 'CLAIMED'
        OR current_setting('test.a09_b_verify_code') <> 'CLAIMED'
        OR (SELECT count(*) FROM faceaccess_auth_internal.initial_admin_activation_flow
            WHERE organization_id IN (current_setting('test.a09_a_org')::bigint,current_setting('test.a09_b_org')::bigint)
            AND state='TOTP_PENDING' AND claim_kind='TOTP_VERIFY') <> 2 THEN
        RAISE EXCEPTION 'A09 fixture did not reach two independently bound TOTP verification claims';
    END IF;
END;
$fixture$;

-- Include fields that activation must preserve, including all password rows and session tables.
CREATE FUNCTION pg_temp.identity_state(p_org bigint)
RETURNS jsonb LANGUAGE sql AS $test$
    SELECT jsonb_build_object(
        'organization',(SELECT to_jsonb(o) FROM faceaccess.organization o WHERE organization_id=p_org),
        'roles',(SELECT jsonb_agg(to_jsonb(r) ORDER BY role_id) FROM faceaccess.role r WHERE organization_id=p_org),
        'capabilities',(SELECT jsonb_agg(to_jsonb(c) ORDER BY role_id,capability_code) FROM faceaccess.role_capability c WHERE organization_id=p_org),
        'passwords_and_other_credentials',(SELECT jsonb_agg(to_jsonb(c) ORDER BY credential_id) FROM faceaccess.user_credential c
            WHERE organization_id=p_org AND credential_type<>'TOTP'),
        'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY session_id) FROM faceaccess.auth_session s WHERE organization_id=p_org),
        'refresh_tokens',(SELECT jsonb_agg(to_jsonb(t) ORDER BY refresh_token_id) FROM faceaccess.auth_refresh_token t WHERE organization_id=p_org));
$test$;

CREATE FUNCTION pg_temp.subject_state(p_org bigint)
RETURNS jsonb LANGUAGE sql AS $test$
    SELECT jsonb_build_object(
        'identity',pg_temp.identity_state(p_org),
        'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM faceaccess.app_user u WHERE organization_id=p_org),
        'factors',(SELECT jsonb_agg(to_jsonb(c) ORDER BY credential_id) FROM faceaccess.user_credential c WHERE organization_id=p_org AND credential_type='TOTP'),
        'flows',(SELECT jsonb_agg(to_jsonb(f) ORDER BY flow_id) FROM faceaccess_auth_internal.initial_admin_activation_flow f WHERE organization_id=p_org),
        'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY audit_log_id) FROM faceaccess.audit_log a WHERE organization_id=p_org));
$test$;

-- Avoid accidentally testing a different moving counter at a 30-second rollover.
CREATE FUNCTION pg_temp.counter_now(p_offset integer)
RETURNS bigint LANGUAGE plpgsql VOLATILE AS $test$
DECLARE
    remaining numeric := 30-mod(extract(epoch FROM clock_timestamp()),30);
BEGIN
    IF remaining<2 THEN PERFORM pg_sleep(remaining::double precision+0.1); END IF;
    RETURN floor(extract(epoch FROM clock_timestamp())/30)::bigint+p_offset;
END;
$test$;

CREATE FUNCTION pg_temp.expect_confirmation(p_label text,p_org bigint,p_flow uuid,p_handle bytea,
    p_version bigint,p_claim uuid,p_factor bigint,p_factor_uuid uuid,p_fingerprint bytea,p_key text,
    p_counter bigint,p_expected text)
RETURNS void LANGUAGE plpgsql AS $test$
DECLARE
    before_state jsonb := pg_temp.subject_state(p_org);
    actual_code text;
BEGIN
    SET LOCAL ROLE faceaccess_admin_mfa_verifier;
    SELECT code INTO STRICT actual_code FROM faceaccess_api.confirm_totp_and_activate_initial_admin(
        p_org,p_flow,p_handle,p_version,p_claim,p_factor,p_factor_uuid,p_fingerprint,p_key,p_counter);
    RESET ROLE;
    IF actual_code IS DISTINCT FROM p_expected THEN
        RAISE EXCEPTION 'A09 confirmation failure: % (expected %, actual %)',p_label,p_expected,actual_code;
    END IF;
    IF p_expected='DENIED' AND before_state IS DISTINCT FROM pg_temp.subject_state(p_org) THEN
        RAISE EXCEPTION 'A09 rejected confirmation changed protected state: %',p_label;
    END IF;
    RAISE NOTICE 'A09 passed: %',p_label;
END;
$test$;

-- Test real alternate factor identities and snapshots from a second eligible tenant.
DO $binding$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    c faceaccess.user_credential%ROWTYPE;
    other_factor faceaccess.user_credential%ROWTYPE;
    test_case record;
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=current_setting('test.a09_a_org')::bigint AND flow_id=current_setting('test.a09_a_flow')::uuid;
    SELECT * INTO STRICT c FROM faceaccess.user_credential WHERE organization_id=f.organization_id AND credential_id=f.factor_credential_id;
    SELECT * INTO STRICT other_factor FROM faceaccess.user_credential
        WHERE organization_id=current_setting('test.a09_b_org')::bigint AND credential_type='TOTP';

    FOR test_case IN SELECT * FROM (VALUES
        ('future counter',pg_temp.counter_now(1)),
        ('old counter',pg_temp.counter_now(-2)),
        ('negative counter',-1::bigint),
        ('missing counter',NULL::bigint)
    ) AS cases(label,counter_value) LOOP
        BEGIN
            -- Recalculate time-dependent cases immediately before the finalizer call.
            PERFORM pg_temp.expect_confirmation(test_case.label,f.organization_id,f.flow_id,f.handle_digest,
                f.version,f.claim_id,c.credential_id,c.mfa_factor_id,sha256(c.mfa_secret_encrypted),c.mfa_key_ref,
                CASE test_case.label WHEN 'future counter' THEN pg_temp.counter_now(1)
                    WHEN 'old counter' THEN pg_temp.counter_now(-2) ELSE test_case.counter_value END,'DENIED');
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back isolated counter probe';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
    END LOOP;

    FOR test_case IN SELECT * FROM (VALUES
        ('wrong factor ID from another tenant',other_factor.credential_id,c.mfa_factor_id,sha256(c.mfa_secret_encrypted),c.mfa_key_ref),
        ('same-subject password ID is not pending factor',f.password_credential_id,c.mfa_factor_id,sha256(c.mfa_secret_encrypted),c.mfa_key_ref),
        ('missing factor ID',NULL::bigint,c.mfa_factor_id,sha256(c.mfa_secret_encrypted),c.mfa_key_ref),
        ('wrong factor UUID from another tenant',c.credential_id,other_factor.mfa_factor_id,sha256(c.mfa_secret_encrypted),c.mfa_key_ref),
        ('missing factor UUID',c.credential_id,NULL::uuid,sha256(c.mfa_secret_encrypted),c.mfa_key_ref),
        ('mismatched encrypted envelope fingerprint',c.credential_id,c.mfa_factor_id,sha256(other_factor.mfa_secret_encrypted),c.mfa_key_ref),
        ('missing envelope fingerprint',c.credential_id,c.mfa_factor_id,NULL::bytea,c.mfa_key_ref),
        ('short envelope fingerprint',c.credential_id,c.mfa_factor_id,substring(sha256(c.mfa_secret_encrypted) from 1 for 31),c.mfa_key_ref),
        ('wrong key reference',c.credential_id,c.mfa_factor_id,sha256(c.mfa_secret_encrypted),other_factor.mfa_key_ref),
        ('missing key reference',c.credential_id,c.mfa_factor_id,sha256(c.mfa_secret_encrypted),NULL::text)
    ) AS cases(label,factor_id,factor_uuid,fingerprint,key_ref) LOOP
        BEGIN
            PERFORM pg_temp.expect_confirmation(test_case.label,f.organization_id,f.flow_id,f.handle_digest,
                f.version,f.claim_id,test_case.factor_id,test_case.factor_uuid,test_case.fingerprint,test_case.key_ref,
                pg_temp.counter_now(0),'DENIED');
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back isolated binding probe';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
    END LOOP;
    FOR test_case IN SELECT * FROM (VALUES
        ('wrong handle',decode(repeat('ff',32),'hex'),f.version,f.claim_id),
        ('stale version',f.handle_digest,f.version-1,f.claim_id),
        ('wrong claim UUID',f.handle_digest,f.version,gen_random_uuid()),
        ('missing claim UUID',f.handle_digest,f.version,NULL::uuid)
    ) AS cases(label,handle_digest,version,claim_id) LOOP
        BEGIN
            PERFORM pg_temp.expect_confirmation(test_case.label,f.organization_id,f.flow_id,test_case.handle_digest,
                test_case.version,test_case.claim_id,c.credential_id,c.mfa_factor_id,sha256(c.mfa_secret_encrypted),c.mfa_key_ref,
                pg_temp.counter_now(0),'DENIED');
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back stale proof probe';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
    END LOOP;
END;
$binding$;

-- All inconsistent stored records are temporary mutations and rolled back independently.
BEGIN;
DO $eligibility$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    c faceaccess.user_credential%ROWTYPE;
    aged faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    test_case record;
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=current_setting('test.a09_a_org')::bigint AND flow_id=current_setting('test.a09_a_flow')::uuid;
    SELECT * INTO STRICT c FROM faceaccess.user_credential WHERE organization_id=f.organization_id AND credential_id=f.factor_credential_id;
    FOR test_case IN SELECT * FROM (VALUES
        ('password revoked after proof',format('UPDATE faceaccess.user_credential SET revoked_at=clock_timestamp() WHERE organization_id=%s AND credential_id=%s',f.organization_id,f.password_credential_id)),
        ('password expired after proof',format('UPDATE faceaccess.user_credential SET expires_at=created_at+interval ''1 microsecond'' WHERE organization_id=%s AND credential_id=%s',f.organization_id,f.password_credential_id)),
        ('factor revoked after claim',format('UPDATE faceaccess.user_credential SET revoked_at=clock_timestamp() WHERE organization_id=%s AND credential_id=%s',f.organization_id,c.credential_id)),
        ('factor expired after claim',format('UPDATE faceaccess.user_credential SET expires_at=created_at+interval ''1 microsecond'' WHERE organization_id=%s AND credential_id=%s',f.organization_id,c.credential_id)),
        ('factor locked after claim',format('UPDATE faceaccess.user_credential SET failed_attempts=5,locked_until=clock_timestamp()+interval ''30 seconds'' WHERE organization_id=%s AND credential_id=%s',f.organization_id,c.credential_id)),
        ('original administrator already active',format('UPDATE faceaccess.app_user SET is_active=true WHERE organization_id=%s AND user_id=%s',f.organization_id,f.user_id)),
        ('original capability removed after proof',format('DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND role_id=%s AND capability_code=''manage_users''',f.organization_id,f.role_id)),
        ('prior activation receipt with inactive account',format(
            'INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,request_id,metadata)
             VALUES(%s,''SYSTEM'',''initial_admin_activated'',''app_user'',%s,''SUCCESS'',gen_random_uuid(),
                jsonb_build_object(''database_principal'',session_user,''version'',1,''claim_id'',gen_random_uuid(),
                    ''password_credential_id'',%s,''factor_credential_id'',%s,''mfa_factor_id'',%L::uuid,
                    ''accepted_counter'',42,''provisioning_audit_id'',%s,''password_enrollment_audit_id'',%s))',
            f.organization_id,f.user_id,f.password_credential_id,c.credential_id,c.mfa_factor_id,
            f.provisioning_audit_id,f.password_enrollment_audit_id))
    ) AS cases(label,mutation) LOOP
        BEGIN
            EXECUTE test_case.mutation;
            PERFORM pg_temp.expect_confirmation(test_case.label,f.organization_id,f.flow_id,f.handle_digest,
                f.version,f.claim_id,c.credential_id,c.mfa_factor_id,sha256(c.mfa_secret_encrypted),c.mfa_key_ref,
                pg_temp.counter_now(0),'DENIED');
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back stale eligibility fixture';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
    END LOOP;

    FOR test_case IN SELECT * FROM (VALUES ('expired verification claim'),('expired password proof'),('expired flow')) AS cases(label) LOOP
        BEGIN
            aged := f;
            aged.claim_expires_at := clock_timestamp()-interval '1 microsecond';
            IF test_case.label='expired password proof' THEN
                aged.password_valid_until := aged.claim_expires_at;
                aged.password_verified_at := aged.password_valid_until-interval '5 minutes';
                aged.identity_verified_at := aged.password_verified_at-interval '1 second';
                aged.created_at := aged.identity_verified_at-interval '1 second';
                aged.expires_at := aged.created_at+interval '10 minutes';
            ELSIF test_case.label='expired flow' THEN
                aged.expires_at := aged.claim_expires_at;
                aged.created_at := aged.expires_at-interval '10 minutes';
                aged.identity_verified_at := aged.created_at+interval '5 minutes';
                aged.password_verified_at := aged.identity_verified_at;
                aged.password_valid_until := aged.expires_at;
            END IF;
            DELETE FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE flow_id=f.flow_id;
            INSERT INTO faceaccess_auth_internal.initial_admin_activation_flow SELECT (aged).*;
            PERFORM pg_temp.expect_confirmation(test_case.label,aged.organization_id,aged.flow_id,aged.handle_digest,
                aged.version,aged.claim_id,c.credential_id,c.mfa_factor_id,sha256(c.mfa_secret_encrypted),c.mfa_key_ref,
                pg_temp.counter_now(0),'DENIED');
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back aged finalization fixture';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
    END LOOP;
END;
$eligibility$;
ROLLBACK;

-- Snapshot and verify the complete successful transaction, including non-targeted state.
CREATE FUNCTION pg_temp.activate_and_assert(p_org bigint,p_flow uuid,p_other_org bigint,p_offset integer)
RETURNS void LANGUAGE plpgsql AS $test$
DECLARE
    before_flow faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    after_flow faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    before_factor faceaccess.user_credential%ROWTYPE;
    after_factor faceaccess.user_credential%ROWTYPE;
    before_user faceaccess.app_user%ROWTYPE;
    after_user faceaccess.app_user%ROWTYPE;
    receipt faceaccess.audit_log%ROWTYPE;
    original_identity jsonb := pg_temp.identity_state(p_org);
    other_state jsonb := pg_temp.subject_state(p_other_org);
    audit_count bigint;
    factor_count bigint;
    accepted_counter bigint;
BEGIN
    SELECT * INTO STRICT before_flow FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=p_org AND flow_id=p_flow;
    SELECT * INTO STRICT before_factor FROM faceaccess.user_credential WHERE organization_id=p_org AND credential_id=before_flow.factor_credential_id;
    SELECT * INTO STRICT before_user FROM faceaccess.app_user WHERE organization_id=p_org AND user_id=before_flow.user_id;
    SELECT count(*) INTO audit_count FROM faceaccess.audit_log WHERE organization_id=p_org;
    SELECT count(*) INTO factor_count FROM faceaccess.user_credential WHERE organization_id=p_org;
    accepted_counter := pg_temp.counter_now(p_offset);
    PERFORM pg_temp.expect_confirmation(
        CASE p_offset WHEN 0 THEN 'current TOTP counter activates' ELSE 'previous TOTP counter activates' END,
        p_org,p_flow,before_flow.handle_digest,before_flow.version,before_flow.claim_id,before_factor.credential_id,
        before_factor.mfa_factor_id,sha256(before_factor.mfa_secret_encrypted),before_factor.mfa_key_ref,accepted_counter,'ACTIVATED');

    SELECT * INTO STRICT after_flow FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE organization_id=p_org AND flow_id=p_flow;
    SELECT * INTO STRICT after_factor FROM faceaccess.user_credential WHERE organization_id=p_org AND credential_id=before_factor.credential_id;
    SELECT * INTO STRICT after_user FROM faceaccess.app_user WHERE organization_id=p_org AND user_id=before_flow.user_id;
    SELECT * INTO STRICT receipt FROM faceaccess.audit_log WHERE organization_id=p_org AND action='initial_admin_activated';

    IF (after_flow.state='ACTIVATED' AND after_flow.version=before_flow.version+1
        AND after_flow.close_reason='ACTIVATED' AND after_flow.closed_at IS NOT NULL
        AND after_flow.challenge_digest IS NULL AND after_flow.handle_digest IS NULL
        AND after_flow.claim_id IS NULL AND after_flow.claim_kind IS NULL AND after_flow.claim_expires_at IS NULL
        AND after_flow.closed_at<before_flow.password_valid_until
        AND after_factor.mfa_last_counter=accepted_counter AND after_factor.mfa_enrolled_at=after_flow.closed_at
        AND after_factor.last_used_at=after_flow.closed_at AND after_factor.expires_at IS NULL
        AND after_factor.failed_attempts=0 AND after_factor.locked_until IS NULL
        AND after_user.is_active AND after_user.updated_at=after_flow.closed_at
        AND NOT before_user.is_active AND before_factor.mfa_enrolled_at IS NULL AND before_factor.mfa_last_counter IS NULL
        AND accepted_counter=floor(extract(epoch FROM receipt.occurred_at)/30)::bigint+p_offset) IS NOT TRUE THEN
        RAISE EXCEPTION 'A09 activation transaction did not commit exact counter, proof and terminal state';
    END IF;

    IF (to_jsonb(before_flow)-ARRAY['state','version','close_reason','closed_at','handle_digest','claim_id','claim_kind','claim_expires_at'])
        IS DISTINCT FROM (to_jsonb(after_flow)-ARRAY['state','version','close_reason','closed_at','handle_digest','claim_id','claim_kind','claim_expires_at'])
        OR (to_jsonb(before_factor)-ARRAY['mfa_last_counter','mfa_enrolled_at','last_used_at','expires_at','failed_attempts','locked_until'])
        IS DISTINCT FROM (to_jsonb(after_factor)-ARRAY['mfa_last_counter','mfa_enrolled_at','last_used_at','expires_at','failed_attempts','locked_until'])
        OR (to_jsonb(before_user)-ARRAY['is_active','updated_at']) IS DISTINCT FROM (to_jsonb(after_user)-ARRAY['is_active','updated_at'])
        OR original_identity IS DISTINCT FROM pg_temp.identity_state(p_org)
        OR other_state IS DISTINCT FROM pg_temp.subject_state(p_other_org)
        OR (SELECT count(*) FROM faceaccess.user_credential WHERE organization_id=p_org)<>factor_count
        OR (SELECT count(*) FROM faceaccess.auth_session WHERE organization_id=p_org)<>0
        OR (SELECT count(*) FROM faceaccess.auth_refresh_token WHERE organization_id=p_org)<>0 THEN
        RAISE EXCEPTION 'A09 activation changed unrelated identity, verifier, capability, session or tenant state';
    END IF;

    IF (receipt.actor_type='SYSTEM' AND receipt.actor_user_id IS NULL AND receipt.ip_address IS NULL
        AND receipt.target_type='app_user' AND receipt.target_id=before_flow.user_id
        AND receipt.outcome='SUCCESS' AND receipt.request_id=p_flow AND receipt.occurred_at=after_flow.closed_at
        AND receipt.metadata=jsonb_build_object('database_principal',session_user,'version',after_flow.version,
            'claim_id',before_flow.claim_id,'password_credential_id',before_flow.password_credential_id,
            'factor_credential_id',before_factor.credential_id,'mfa_factor_id',before_factor.mfa_factor_id,
            'accepted_counter',accepted_counter,'provisioning_audit_id',before_flow.provisioning_audit_id,
            'password_enrollment_audit_id',before_flow.password_enrollment_audit_id)) IS NOT TRUE
        OR (SELECT count(*) FROM faceaccess.audit_log WHERE organization_id=p_org)<>audit_count+1 THEN
        RAISE EXCEPTION 'A09 activation receipt is missing, duplicated or contains incorrect metadata';
    END IF;
    RAISE NOTICE 'A09 passed: atomic exact activation receipt and no unrelated changes';
END;
$test$;

-- Retained elapsed lock and failure history must be cleared only on verified activation.
UPDATE faceaccess.user_credential SET failed_attempts=5,locked_until=clock_timestamp()-interval '1 second'
    WHERE organization_id=:a_organization_id AND credential_id=:a_factor_id;
SELECT pg_temp.activate_and_assert(:a_organization_id,:'a_flow',:b_organization_id,0);
SELECT pg_temp.activate_and_assert(:b_organization_id,:'b_flow',:a_organization_id,-1);

-- Replay the actual consumed claim/version/counter, then attempt a fresh issue for the activated user.
SELECT mfa_last_counter AS counter,encode(sha256(mfa_secret_encrypted),'hex') AS fingerprint
    FROM faceaccess.user_credential WHERE organization_id=:a_organization_id AND credential_id=:a_factor_id \gset a_
SELECT pg_temp.expect_confirmation('exact captured result replay cannot activate again',:a_organization_id,:'a_flow',
    decode(repeat('cc',32),'hex'),:a_verify_version,:'a_verify_claim',:a_factor_id,:'a_factor_uuid',
    decode(:'a_fingerprint','hex'),'fixture-key-a',:a_counter,'DENIED');
SELECT pg_temp.expect_confirmation('new counter cannot reopen already activated flow',:a_organization_id,:'a_flow',
    decode(repeat('cc',32),'hex'),:a_verify_version,:'a_verify_claim',:a_factor_id,:'a_factor_uuid',
    decode(:'a_fingerprint','hex'),'fixture-key-a',pg_temp.counter_now(0),'DENIED');

BEGIN;
DO $duplicate$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    prov uuid;
    approval uuid;
    before_state jsonb;
    actual_code text;
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=current_setting('test.a09_a_org')::bigint AND flow_id=current_setting('test.a09_a_flow')::uuid;
    SELECT request_id INTO STRICT prov FROM faceaccess.audit_log
        WHERE organization_id=f.organization_id AND audit_log_id=f.provisioning_audit_id;
    SELECT request_id INTO STRICT approval FROM faceaccess.audit_log
        WHERE organization_id=f.organization_id AND audit_log_id=f.password_enrollment_audit_id;
    before_state := pg_temp.subject_state(f.organization_id);
    SET LOCAL ROLE faceaccess_activation_approval;
    SELECT code INTO STRICT actual_code FROM faceaccess_api.issue_initial_admin_activation(f.organization_id,gen_random_uuid(),
        f.user_id,prov,approval,decode(repeat('ab',32),'hex'),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),NULL,NULL);
    RESET ROLE;
    IF actual_code IS DISTINCT FROM 'DENIED' OR before_state IS DISTINCT FROM pg_temp.subject_state(f.organization_id) THEN
        RAISE EXCEPTION 'A09 duplicate activation issue changed the already activated account';
    END IF;
    RAISE NOTICE 'A09 passed: already activated original user cannot issue new activation';
END;
$duplicate$;
ROLLBACK;

\echo A09 current/previous counter confirmation, exact-factor binding, expiry, atomic activation and replay checks passed.
