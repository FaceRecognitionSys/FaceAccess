\set ON_ERROR_STOP on
DO $guard$
BEGIN
    IF current_database() <> 'faceaccess_role_test' OR current_setting('server_version_num') <> '170012'
        OR current_setting('data_directory') NOT LIKE '%faceaccess-pg-test-%' THEN
        RAISE EXCEPTION 'A08 requires the disposable PostgreSQL 17.12 harness';
    END IF;
END;
$guard$;

-- Reuse the genuine onboarding and redeemed-challenge fixture pattern from A06/A07.
-- All verifier and envelope inputs are synthetic; real Argon2id and AES-GCM were exercised previously.
SELECT gen_random_uuid() AS prov, gen_random_uuid() AS approval, gen_random_uuid() AS flow \gset a_
SET ROLE faceaccess_provisioning;
SELECT * FROM faceaccess_api.provision_organization(
    'Proof fixture a', 'a08-proof-a', 'Synthetic', 'Test', 'Admin', 'admin', :'a_prov') \gset a_
SELECT faceaccess_api.authorize_initial_admin_enrollment(:a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval');
RESET ROLE;
SET ROLE faceaccess_authentication;
SELECT faceaccess_api.enroll_initial_admin_password(
    :a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval',
    '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A',21) || 'A$' || repeat('A',42) || 'A');
RESET ROLE;
SET ROLE faceaccess_activation_approval;
SELECT code AS issue_code FROM faceaccess_api.issue_initial_admin_activation(
    :a_organization_id,:'a_flow',:a_administrator_user_id,:'a_prov',:'a_approval',
    decode(repeat('aa',32),'hex'),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),NULL,NULL) \gset a_
SELECT code AS redeem_code FROM faceaccess_api.redeem_initial_admin_activation(
    :a_organization_id,:'a_flow',decode(repeat('aa',32),'hex'),decode(repeat('bb',32),'hex')) \gset a_
RESET ROLE;
SELECT gen_random_uuid() AS prov, gen_random_uuid() AS approval, gen_random_uuid() AS flow \gset b_
SET ROLE faceaccess_provisioning;
SELECT * FROM faceaccess_api.provision_organization(
    'Proof fixture b', 'a08-proof-b', 'Synthetic', 'Test', 'Admin', 'admin', :'b_prov') \gset b_
SELECT faceaccess_api.authorize_initial_admin_enrollment(:b_organization_id,:b_administrator_user_id,:'b_prov',:'b_approval');
RESET ROLE;
SET ROLE faceaccess_authentication;
SELECT faceaccess_api.enroll_initial_admin_password(
    :b_organization_id,:b_administrator_user_id,:'b_prov',:'b_approval',
    '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('B',21) || 'A$' || repeat('B',42) || 'A');
RESET ROLE;
SET ROLE faceaccess_activation_approval;
SELECT code AS issue_code FROM faceaccess_api.issue_initial_admin_activation(
    :b_organization_id,:'b_flow',:b_administrator_user_id,:'b_prov',:'b_approval',
    decode(repeat('aa',32),'hex'),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),NULL,NULL) \gset b_
SELECT code AS redeem_code FROM faceaccess_api.redeem_initial_admin_activation(
    :b_organization_id,:'b_flow',decode(repeat('aa',32),'hex'),decode(repeat('dd',32),'hex')) \gset b_
RESET ROLE;

SELECT set_config('test.a08_a_org',:'a_organization_id',false),
    set_config('test.a08_a_flow',:'a_flow',false),
    set_config('test.a08_b_org',:'b_organization_id',false),
    set_config('test.a08_b_flow',:'b_flow',false),
    set_config('test.a08_a_issue',:'a_issue_code',false),
    set_config('test.a08_a_redeem',:'a_redeem_code',false),
    set_config('test.a08_b_issue',:'b_issue_code',false),
    set_config('test.a08_b_redeem',:'b_redeem_code',false) \gset
DO $fixture$
BEGIN
    IF current_setting('test.a08_a_issue') <> 'CREATED' OR current_setting('test.a08_b_issue') <> 'CREATED'
       OR current_setting('test.a08_a_redeem') <> 'ADVANCED' OR current_setting('test.a08_b_redeem') <> 'ADVANCED' THEN
        RAISE EXCEPTION 'A08 fixture did not reach PASSWORD_PENDING';
    END IF;
END;
$fixture$;

-- Compare complete synthetic state internally without printing verifier material.
CREATE FUNCTION pg_temp.subject_snapshot(p_org bigint)
RETURNS jsonb LANGUAGE sql AS $test$
    SELECT jsonb_build_object(
        'flows',(SELECT jsonb_agg(to_jsonb(f) ORDER BY flow_id)
            FROM faceaccess_auth_internal.initial_admin_activation_flow f WHERE organization_id=p_org),
        'credentials',(SELECT jsonb_agg(to_jsonb(c) ORDER BY credential_id)
            FROM faceaccess.user_credential c WHERE organization_id=p_org),
        'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY audit_log_id)
            FROM faceaccess.audit_log a WHERE organization_id=p_org));
$test$;

CREATE FUNCTION pg_temp.claim_original_password(p_org bigint,p_flow uuid)
RETURNS void LANGUAGE plpgsql AS $test$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    c faceaccess.user_credential%ROWTYPE;
    result faceaccess_api.initial_admin_activation_result;
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=p_org AND flow_id=p_flow;
    SELECT * INTO STRICT c FROM faceaccess.user_credential
        WHERE organization_id=p_org AND credential_id=f.password_credential_id;
    SET LOCAL ROLE faceaccess_admin_password_verifier;
    SELECT * INTO STRICT result FROM faceaccess_api.claim_initial_admin_password(p_org,p_flow,f.handle_digest);
    RESET ROLE;
    IF (result.code='CLAIMED' AND result.version=f.version+1 AND result.user_id=f.user_id
        AND result.password_credential_id=c.credential_id AND result.password_input_profile='UTF8_NFC_V1'
        AND result.secret_hash=c.secret_hash AND result.mfa_secret_encrypted IS NULL) IS NOT TRUE
        OR NOT EXISTS (SELECT FROM faceaccess.user_credential WHERE organization_id=p_org AND credential_id=c.credential_id
            AND failed_attempts=c.failed_attempts AND locked_until IS NOT DISTINCT FROM c.locked_until) THEN
        RAISE EXCEPTION 'A08 password claim did not return exact original verifier or preserved lock state';
    END IF;
    RAISE NOTICE 'A08 passed: exact tenant-bound original password claim';
END;
$test$;

CREATE FUNCTION pg_temp.expect_password_result(p_label text,p_role name,p_org bigint,p_flow uuid,
    p_handle bytea,p_version bigint,p_claim uuid,p_credential bigint,p_next bytea,p_expected text)
RETURNS void LANGUAGE plpgsql AS $test$
DECLARE
    before_state jsonb := pg_temp.subject_snapshot(p_org);
    actual_code text;
BEGIN
    BEGIN
        EXECUTE format('SET LOCAL ROLE %I',p_role);
        SELECT code INTO STRICT actual_code FROM faceaccess_api.record_initial_admin_password_verified(
            p_org,p_flow,p_handle,p_version,p_claim,p_credential,p_next);
        RESET ROLE;
    EXCEPTION WHEN insufficient_privilege THEN actual_code := 'FORBIDDEN';
    END;
    IF actual_code IS DISTINCT FROM p_expected THEN
        RAISE EXCEPTION 'A08 password authorization/binding failure: % (expected %, actual %)',p_label,p_expected,actual_code;
    END IF;
    IF p_expected<>'ADVANCED' AND before_state IS DISTINCT FROM pg_temp.subject_snapshot(p_org) THEN
        RAISE EXCEPTION 'A08 denied password proof changed flow or credential: %',p_label;
    END IF;
    RAISE NOTICE 'A08 passed: %',p_label;
END;
$test$;

-- Seed the elapsed lock to verify that a successful proof clears a genuinely non-NULL deadline.
UPDATE faceaccess.user_credential SET failed_attempts=5,locked_until=clock_timestamp()-interval '1 second'
    WHERE organization_id=:a_organization_id AND credential_type='PASSWORD';
SELECT pg_temp.claim_original_password(:a_organization_id,:'a_flow');
SELECT pg_temp.claim_original_password(:b_organization_id,:'b_flow');

SELECT claim_id AS claim, version, password_credential_id AS password_id
    FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE flow_id=:'a_flow' \gset a_
SELECT claim_id AS claim, version, password_credential_id AS password_id
    FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE flow_id=:'b_flow' \gset b_

SELECT pg_temp.expect_password_result('platform cannot submit password verification','faceaccess_activation_approval',
    :a_organization_id,:'a_flow',decode(repeat('bb',32),'hex'),:a_version,:'a_claim',:a_password_id,decode(repeat('cc',32),'hex'),'FORBIDDEN');
SELECT pg_temp.expect_password_result('MFA verifier cannot submit password verification','faceaccess_admin_mfa_verifier',
    :a_organization_id,:'a_flow',decode(repeat('bb',32),'hex'),:a_version,:'a_claim',:a_password_id,decode(repeat('cc',32),'hex'),'FORBIDDEN');
SELECT pg_temp.expect_password_result('other tenant real password ID cannot satisfy claim','faceaccess_admin_password_verifier',
    :a_organization_id,:'a_flow',decode(repeat('bb',32),'hex'),:a_version,:'a_claim',:b_password_id,decode(repeat('cc',32),'hex'),'DENIED');
SELECT pg_temp.expect_password_result('other tenant real password claim cannot satisfy result','faceaccess_admin_password_verifier',
    :b_organization_id,:'b_flow',decode(repeat('dd',32),'hex'),:b_version,:'a_claim',:b_password_id,decode(repeat('ee',32),'hex'),'DENIED');

BEGIN;
UPDATE faceaccess.user_credential SET locked_until=clock_timestamp()+interval '30 seconds'
    WHERE organization_id=:a_organization_id AND credential_id=:a_password_id;
SELECT pg_temp.expect_password_result('new credential lock blocks already admitted successful proof','faceaccess_admin_password_verifier',
    :a_organization_id,:'a_flow',decode(repeat('bb',32),'hex'),:a_version,:'a_claim',:a_password_id,decode(repeat('cc',32),'hex'),'DENIED');
ROLLBACK;

SELECT pg_temp.expect_password_result('exact original proof clears elapsed lock','faceaccess_admin_password_verifier',
    :a_organization_id,:'a_flow',decode(repeat('bb',32),'hex'),:a_version,:'a_claim',:a_password_id,decode(repeat('cc',32),'hex'),'ADVANCED');
SELECT pg_temp.expect_password_result('exact second subject password proof','faceaccess_admin_password_verifier',
    :b_organization_id,:'b_flow',decode(repeat('dd',32),'hex'),:b_version,:'b_claim',:b_password_id,decode(repeat('ee',32),'hex'),'ADVANCED');

DO $verified$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=current_setting('test.a08_a_org')::bigint AND flow_id=current_setting('test.a08_a_flow')::uuid;
    IF (f.state='PASSWORD_VERIFIED' AND f.handle_digest=decode(repeat('cc',32),'hex')
        AND f.password_verified_at IS NOT NULL AND f.password_valid_until=least(f.expires_at,f.password_verified_at+interval '5 minutes')
        AND f.claim_id IS NULL AND f.claim_kind IS NULL AND f.claim_expires_at IS NULL) IS NOT TRUE
        OR NOT EXISTS (SELECT FROM faceaccess.user_credential WHERE organization_id=f.organization_id
            AND credential_id=f.password_credential_id AND failed_attempts=0 AND locked_until IS NULL
            AND last_used_at=f.password_verified_at)
        OR (SELECT count(*) FROM faceaccess.audit_log WHERE organization_id=f.organization_id AND request_id=f.flow_id
            AND action='initial_admin_activation_password_verified' AND outcome='SUCCESS'
            AND metadata->'password_credential_id'=to_jsonb(f.password_credential_id)
            AND metadata->'version'=to_jsonb(f.version)) <> 1 THEN
        RAISE EXCEPTION 'A08 successful password result did not persist the exact proof and credential reset';
    END IF;
END;
$verified$;

CREATE FUNCTION pg_temp.expect_setup(p_label text,p_org bigint,p_flow uuid,p_handle bytea,p_expected text)
RETURNS void LANGUAGE plpgsql AS $test$
DECLARE
    before_state jsonb := pg_temp.subject_snapshot(p_org);
    result faceaccess_api.initial_admin_activation_result;
BEGIN
    SET LOCAL ROLE faceaccess_admin_mfa_verifier;
    SELECT * INTO STRICT result FROM faceaccess_api.claim_initial_admin_totp_setup(p_org,p_flow,p_handle);
    RESET ROLE;
    IF result.code IS DISTINCT FROM p_expected THEN
        RAISE EXCEPTION 'A08 setup authorization failure: % (expected %, actual %)',p_label,p_expected,result.code;
    END IF;
    IF p_expected<>'CLAIMED' AND before_state IS DISTINCT FROM pg_temp.subject_snapshot(p_org) THEN
        RAISE EXCEPTION 'A08 rejected setup changed state';
    END IF;
    RAISE NOTICE 'A08 passed: %',p_label;
END;
$test$;

SELECT pg_temp.expect_setup('old password handle denied by MFA setup',:a_organization_id,:'a_flow',decode(repeat('bb',32),'hex'),'DENIED');
SELECT pg_temp.expect_setup('other subject rotated handle denied',:a_organization_id,:'a_flow',decode(repeat('ee',32),'hex'),'DENIED');
SELECT pg_temp.expect_setup('rotated handle admits exact subject setup',:a_organization_id,:'a_flow',decode(repeat('cc',32),'hex'),'CLAIMED');
SELECT pg_temp.expect_setup('second subject setup control',:b_organization_id,:'b_flow',decode(repeat('ee',32),'hex'),'CLAIMED');
SELECT claim_id AS setup_claim,version AS setup_version FROM faceaccess_auth_internal.initial_admin_activation_flow
    WHERE flow_id=:'a_flow' \gset a_
SELECT claim_id AS setup_claim,version AS setup_version FROM faceaccess_auth_internal.initial_admin_activation_flow
    WHERE flow_id=:'b_flow' \gset b_
SELECT gen_random_uuid() AS factor_uuid \gset a_

CREATE FUNCTION pg_temp.fixture_envelope()
RETURNS bytea LANGUAGE sql IMMUTABLE AS $test$
    SELECT decode('010100000001'||repeat('00',49),'hex');
$test$;

CREATE FUNCTION pg_temp.expect_store(p_label text,p_org bigint,p_flow uuid,p_handle bytea,p_version bigint,
    p_claim uuid,p_factor uuid,p_envelope bytea,p_key text,p_expected text)
RETURNS void LANGUAGE plpgsql AS $test$
DECLARE
    before_state jsonb := pg_temp.subject_snapshot(p_org);
    actual_code text;
    constraint_name text;
BEGIN
    BEGIN
        SET LOCAL ROLE faceaccess_admin_mfa_verifier;
        SELECT code INTO STRICT actual_code FROM faceaccess_api.store_initial_admin_totp(
            p_org,p_flow,p_handle,p_version,p_claim,p_factor,p_envelope,p_key);
        RESET ROLE;
    EXCEPTION WHEN unique_violation THEN
        GET STACKED DIAGNOSTICS constraint_name=CONSTRAINT_NAME;
        IF constraint_name <> 'credential_totp_factor_uuid_idx' THEN RAISE; END IF;
        actual_code := 'DUPLICATE_FACTOR';
    END;
    IF actual_code IS DISTINCT FROM p_expected THEN
        RAISE EXCEPTION 'A08 pending-factor failure: % (expected %, actual %)',p_label,p_expected,actual_code;
    END IF;
    IF p_expected<>'ADVANCED' AND before_state IS DISTINCT FROM pg_temp.subject_snapshot(p_org) THEN
        RAISE EXCEPTION 'A08 rejected setup result changed state or created a factor: %',p_label;
    END IF;
    RAISE NOTICE 'A08 passed: %',p_label;
END;
$test$;

SELECT pg_temp.expect_store('other subject real setup claim rejected',:a_organization_id,:'a_flow',decode(repeat('cc',32),'hex'),
    :a_setup_version,:'b_setup_claim',:'a_factor_uuid',pg_temp.fixture_envelope(),'synthetic-key','DENIED');
SELECT pg_temp.expect_store('other subject real setup handle rejected',:a_organization_id,:'a_flow',decode(repeat('ee',32),'hex'),
    :a_setup_version,:'a_setup_claim',:'a_factor_uuid',pg_temp.fixture_envelope(),'synthetic-key','DENIED');
SELECT pg_temp.expect_store('flow locator cannot be combined with other tenant',:b_organization_id,:'a_flow',decode(repeat('cc',32),'hex'),
    :a_setup_version,:'a_setup_claim',:'a_factor_uuid',pg_temp.fixture_envelope(),'synthetic-key','DENIED');
SELECT pg_temp.expect_store('old password handle rejected at store',:a_organization_id,:'a_flow',decode(repeat('bb',32),'hex'),
    :a_setup_version,:'a_setup_claim',:'a_factor_uuid',pg_temp.fixture_envelope(),'synthetic-key','DENIED');

-- The physical checks already passed A02; check equivalent rejection at the scoped store routine.
DO $malformed$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    test_case record;
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=current_setting('test.a08_a_org')::bigint AND flow_id=current_setting('test.a08_a_flow')::uuid;
    FOR test_case IN SELECT * FROM (VALUES
        ('missing factor UUID',NULL::uuid,pg_temp.fixture_envelope(),'synthetic-key'),
        ('nil factor UUID','00000000-0000-0000-0000-000000000000'::uuid,pg_temp.fixture_envelope(),'synthetic-key'),
        ('null envelope',gen_random_uuid(),NULL::bytea,'synthetic-key'),
        ('truncated envelope',gen_random_uuid(),substring(pg_temp.fixture_envelope() from 1 for 54),'synthetic-key'),
        ('oversized envelope',gen_random_uuid(),decode(repeat('00',4151),'hex'),'synthetic-key'),
        ('unsupported envelope version',gen_random_uuid(),set_byte(pg_temp.fixture_envelope(),0,2),'synthetic-key'),
        ('unsupported envelope algorithm',gen_random_uuid(),set_byte(pg_temp.fixture_envelope(),1,2),'synthetic-key'),
        ('wrapped length mismatch',gen_random_uuid(),set_byte(pg_temp.fixture_envelope(),5,2),'synthetic-key'),
        ('blank key reference',gen_random_uuid(),pg_temp.fixture_envelope(),'  '),
        ('oversized key reference',gen_random_uuid(),pg_temp.fixture_envelope(),repeat('x',257)),
        ('null key reference',gen_random_uuid(),pg_temp.fixture_envelope(),NULL)
    ) AS cases(label,factor_id,envelope,key_ref) LOOP
        BEGIN
            PERFORM pg_temp.expect_store(test_case.label,f.organization_id,f.flow_id,f.handle_digest,f.version,f.claim_id,
                test_case.factor_id,test_case.envelope,test_case.key_ref,'DENIED');
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back independent fixture context';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
    END LOOP;
END;
$malformed$;

BEGIN;
DO $eligibility$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    aged faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    test_case record;
    factor_uuid uuid := gen_random_uuid();
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=current_setting('test.a08_a_org')::bigint AND flow_id=current_setting('test.a08_a_flow')::uuid;
    FOR test_case IN SELECT * FROM (VALUES
        ('approval removed after setup claim',format('DELETE FROM faceaccess.audit_log WHERE organization_id=%s AND action=''initial_admin_enrollment_authorized''',f.organization_id)),
        ('approval timing invalid after setup claim',format('UPDATE faceaccess.audit_log SET occurred_at=occurred_at+interval ''1 hour'' WHERE organization_id=%s AND action=''initial_admin_enrollment_authorized''',f.organization_id)),
        ('new unrevoked pending factor prevents setup',format(
            'INSERT INTO faceaccess.user_credential(organization_id,user_id,credential_type,mfa_factor_id,mfa_secret_encrypted,mfa_key_ref,expires_at)
             VALUES(%s,%s,''TOTP'',gen_random_uuid(),pg_temp.fixture_envelope(),''synthetic-key'',%L)',f.organization_id,f.user_id,f.password_valid_until)),
        ('verified factor prevents replacement',format(
            'INSERT INTO faceaccess.user_credential(organization_id,user_id,credential_type,mfa_factor_id,mfa_secret_encrypted,mfa_key_ref,mfa_enrolled_at,mfa_last_counter,last_used_at)
             VALUES(%s,%s,''TOTP'',gen_random_uuid(),pg_temp.fixture_envelope(),''synthetic-key'',now(),42,now())',f.organization_id,f.user_id))
    ) AS cases(label,mutation) LOOP
        BEGIN
            EXECUTE test_case.mutation;
            PERFORM pg_temp.expect_store(test_case.label,f.organization_id,f.flow_id,f.handle_digest,f.version,f.claim_id,
                gen_random_uuid(),pg_temp.fixture_envelope(),'synthetic-key','DENIED');
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back inconsistent fixture';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
    END LOOP;

    -- Move the proof and claim cutoff together to satisfy all physical date guards.
    BEGIN
        aged := f;
        aged.password_valid_until := clock_timestamp();
        aged.password_verified_at := aged.password_valid_until-interval '5 minutes';
        aged.identity_verified_at := aged.password_verified_at-interval '1 second';
        aged.created_at := aged.identity_verified_at-interval '1 second';
        aged.expires_at := aged.created_at+interval '10 minutes';
        aged.claim_expires_at := aged.password_valid_until;
        DELETE FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE flow_id=f.flow_id;
        INSERT INTO faceaccess_auth_internal.initial_admin_activation_flow SELECT (aged).*;
        PERFORM pg_temp.expect_store('expired password proof and setup claim deny store',aged.organization_id,aged.flow_id,
            aged.handle_digest,aged.version,aged.claim_id,gen_random_uuid(),pg_temp.fixture_envelope(),'synthetic-key','DENIED');
        RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back aged proof fixture';
    EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
    END;

    -- UUID uniqueness includes revoked history; rejected insert must leave setup claim untouched.
    BEGIN
        INSERT INTO faceaccess.user_credential(organization_id,user_id,credential_type,mfa_factor_id,mfa_secret_encrypted,mfa_key_ref,revoked_at)
        VALUES(f.organization_id,f.user_id,'TOTP',factor_uuid,pg_temp.fixture_envelope(),'synthetic-key',now());
        PERFORM pg_temp.expect_store('reused revoked factor UUID rejected',f.organization_id,f.flow_id,
            f.handle_digest,f.version,f.claim_id,factor_uuid,pg_temp.fixture_envelope(),'synthetic-key','DUPLICATE_FACTOR');
        RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back revoked factor fixture';
    EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
    END;
END;
$eligibility$;
ROLLBACK;

SELECT pg_temp.expect_store('exact setup proof creates one bound pending factor',:a_organization_id,:'a_flow',
    decode(repeat('cc',32),'hex'),:a_setup_version,:'a_setup_claim',:'a_factor_uuid',pg_temp.fixture_envelope(),'synthetic-key','ADVANCED');
SELECT set_config('test.a08_factor_uuid',:'a_factor_uuid',false),
    set_config('test.a08_setup_claim',:'a_setup_claim',false) \gset
DO $pending$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    c faceaccess.user_credential%ROWTYPE;
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=current_setting('test.a08_a_org')::bigint AND flow_id=current_setting('test.a08_a_flow')::uuid;
    SELECT * INTO STRICT c FROM faceaccess.user_credential WHERE organization_id=f.organization_id AND credential_id=f.factor_credential_id;
    IF (f.state='TOTP_PENDING' AND f.claim_id IS NULL AND f.claim_kind IS NULL AND f.claim_expires_at IS NULL
        AND f.totp_attempts=0 AND c.user_id=f.user_id AND c.credential_type='TOTP'
        AND c.mfa_factor_id=current_setting('test.a08_factor_uuid')::uuid
        AND c.mfa_secret_encrypted=pg_temp.fixture_envelope() AND c.mfa_key_ref='synthetic-key'
        AND c.expires_at=f.password_valid_until AND c.created_at<c.expires_at
        AND c.mfa_enrolled_at IS NULL AND c.mfa_last_counter IS NULL AND c.secret_hash IS NULL
        AND c.revoked_at IS NULL AND c.failed_attempts=0) IS NOT TRUE
        OR (SELECT count(*) FROM faceaccess.user_credential WHERE organization_id=f.organization_id AND credential_type='TOTP') <> 1
        OR (SELECT count(*) FROM faceaccess.audit_log WHERE organization_id=f.organization_id AND request_id=f.flow_id
            AND action='initial_admin_activation_totp_started' AND outcome='SUCCESS'
            AND occurred_at=c.created_at AND metadata->'factor_credential_id'=to_jsonb(c.credential_id)
            AND metadata->'mfa_factor_id'=to_jsonb(c.mfa_factor_id)
            AND metadata->'claim_id'=to_jsonb(current_setting('test.a08_setup_claim')::uuid)
            AND metadata->'version'=to_jsonb(f.version)) <> 1 THEN
        RAISE EXCEPTION 'A08 pending factor or its correlated receipt is incorrectly bound';
    END IF;
    RAISE NOTICE 'A08 passed: exact pending factor fields, expiry, and audit binding';
END;
$pending$;

SELECT pg_temp.expect_store('consumed setup claim cannot replace pending factor',:a_organization_id,:'a_flow',
    decode(repeat('cc',32),'hex'),:a_setup_version,:'a_setup_claim',gen_random_uuid(),pg_temp.fixture_envelope(),'synthetic-key','DENIED');

BEGIN;
DO $factor_claim$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    c faceaccess.user_credential%ROWTYPE;
    result faceaccess_api.initial_admin_activation_result;
    before_state jsonb;
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=current_setting('test.a08_a_org')::bigint AND flow_id=current_setting('test.a08_a_flow')::uuid;
    SELECT * INTO STRICT c FROM faceaccess.user_credential WHERE organization_id=f.organization_id AND credential_id=f.factor_credential_id;
    BEGIN
        SET LOCAL ROLE faceaccess_admin_mfa_verifier;
        SELECT * INTO STRICT result FROM faceaccess_api.claim_initial_admin_totp_verification(f.organization_id,f.flow_id,f.handle_digest);
        RESET ROLE;
        IF (result.code='CLAIMED' AND result.user_id=f.user_id AND result.factor_credential_id=c.credential_id
            AND result.mfa_factor_id=c.mfa_factor_id AND result.mfa_secret_encrypted=c.mfa_secret_encrypted
            AND result.mfa_key_ref=c.mfa_key_ref AND result.secret_hash IS NULL) IS NOT TRUE THEN
            RAISE EXCEPTION 'A08 verification claim returned wrong factor snapshot';
        END IF;
        RAISE NOTICE 'A08 passed: MFA claim returns exact bound encrypted factor only';
        RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back factor lookup control';
    EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
    END;
    BEGIN
        UPDATE faceaccess.user_credential SET expires_at=created_at+interval '1 microsecond'
        WHERE organization_id=c.organization_id AND credential_id=c.credential_id;
        before_state := pg_temp.subject_snapshot(f.organization_id);
        SET LOCAL ROLE faceaccess_admin_mfa_verifier;
        SELECT * INTO STRICT result FROM faceaccess_api.claim_initial_admin_totp_verification(f.organization_id,f.flow_id,f.handle_digest);
        RESET ROLE;
        IF result.code IS DISTINCT FROM 'DENIED' OR before_state IS DISTINCT FROM pg_temp.subject_snapshot(f.organization_id) THEN
            RAISE EXCEPTION 'A08 expired pending factor was admitted or changed state';
        END IF;
        RAISE NOTICE 'A08 passed: expired pending factor rejected during otherwise fresh proof';
        RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back expired factor fixture';
    EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
    END;
END;
$factor_claim$;
ROLLBACK;

\echo A08 password proof, role authorization, handle rotation, pending-factor binding and expiry checks passed.
