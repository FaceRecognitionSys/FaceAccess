\set ON_ERROR_STOP on
DO $guard$
BEGIN
    IF current_database() <> 'faceaccess_role_test'
       OR current_setting('server_version_num') <> '170012'
       OR current_setting('data_directory') NOT LIKE '%faceaccess-pg-test-%' THEN
        RAISE EXCEPTION 'A07 requires the disposable PostgreSQL 17.12 harness';
    END IF;
END;
$guard$;

-- Use the genuine post-0009 onboarding and challenge entry points as fixture setup.
-- PHCs, digests and envelope bytes are synthetic; actual proof verification was tested separately.
SELECT gen_random_uuid() AS prov, gen_random_uuid() AS approval, gen_random_uuid() AS flow \gset a_
SET ROLE faceaccess_provisioning;
SELECT * FROM faceaccess_api.provision_organization(
    'Claim fixture a', 'a07-claim-a', 'Synthetic', 'Test', 'Admin', 'admin', :'a_prov') \gset a_
SELECT faceaccess_api.authorize_initial_admin_enrollment(:a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval');
RESET ROLE;
SET ROLE faceaccess_authentication;
SELECT faceaccess_api.enroll_initial_admin_password(
    :a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval',
    '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A',22) || '$' || repeat('A',43));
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
    'Claim fixture b', 'a07-claim-b', 'Synthetic', 'Test', 'Admin', 'admin', :'b_prov') \gset b_
SELECT faceaccess_api.authorize_initial_admin_enrollment(:b_organization_id,:b_administrator_user_id,:'b_prov',:'b_approval');
RESET ROLE;
SET ROLE faceaccess_authentication;
SELECT faceaccess_api.enroll_initial_admin_password(
    :b_organization_id,:b_administrator_user_id,:'b_prov',:'b_approval',
    '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A',22) || '$' || repeat('A',43));
RESET ROLE;
SET ROLE faceaccess_activation_approval;
SELECT code AS issue_code FROM faceaccess_api.issue_initial_admin_activation(
    :b_organization_id,:'b_flow',:b_administrator_user_id,:'b_prov',:'b_approval',
    decode(repeat('aa',32),'hex'),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),NULL,NULL) \gset b_
SELECT code AS redeem_code FROM faceaccess_api.redeem_initial_admin_activation(
    :b_organization_id,:'b_flow',decode(repeat('aa',32),'hex'),decode(repeat('bb',32),'hex')) \gset b_
RESET ROLE;

SELECT set_config('test.a07_a_org',:'a_organization_id',false),
    set_config('test.a07_a_flow',:'a_flow',false),
    set_config('test.a07_b_org',:'b_organization_id',false),
    set_config('test.a07_b_flow',:'b_flow',false),
    set_config('test.a07_a_issue',:'a_issue_code',false),
    set_config('test.a07_b_issue',:'b_issue_code',false),
    set_config('test.a07_a_redeem',:'a_redeem_code',false),
    set_config('test.a07_b_redeem',:'b_redeem_code',false) \gset

DO $fixture$
BEGIN
    IF current_setting('test.a07_a_issue') <> 'CREATED' OR current_setting('test.a07_b_issue') <> 'CREATED'
        OR current_setting('test.a07_a_redeem') <> 'ADVANCED' OR current_setting('test.a07_b_redeem') <> 'ADVANCED' THEN
        RAISE EXCEPTION 'A07 fixture did not reach PASSWORD_PENDING';
    END IF;
    IF EXISTS (SELECT FROM information_schema.columns WHERE table_schema='faceaccess_auth_internal'
        AND table_name='initial_admin_activation_flow' AND column_name IN ('secret_hash','mfa_secret_encrypted','mfa_key_ref')) THEN
        RAISE EXCEPTION 'A07 verifier material persisted in the flow relation';
    END IF;
END;
$fixture$;

CREATE FUNCTION pg_temp.credential_state(p_org bigint)
RETURNS jsonb LANGUAGE sql AS $test$
    SELECT jsonb_agg(jsonb_build_array(credential_id,failed_attempts,locked_until,last_used_at,revoked_at,mfa_last_counter)
        ORDER BY credential_id) FROM faceaccess.user_credential WHERE organization_id=p_org;
$test$;

-- Execute one actual scoped API operation per transaction and assert its authoritative changes.
CREATE FUNCTION pg_temp.expect_operation(p_label text,p_org bigint,p_flow uuid,p_operation text,
    p_expected text,p_delta integer,p_variant text DEFAULT 'valid')
RETURNS void LANGUAGE plpgsql AS $test$
DECLARE
    before_row faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    after_row faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    result faceaccess_api.initial_admin_activation_result;
    before_credentials jsonb;
    before_audit bigint;
    argument_handle bytea;
    argument_next bytea := decode(repeat('cc',32),'hex');
    argument_claim uuid;
    argument_version bigint;
    argument_password bigint;
    argument_factor bigint;
    argument_factor_uuid uuid;
    argument_reason text;
    claim_kind_expected text;
    claim_time timestamptz;
BEGIN
    SELECT * INTO STRICT before_row FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=p_org AND flow_id=p_flow;
    before_credentials := pg_temp.credential_state(p_org);
    SELECT count(*) INTO before_audit FROM faceaccess.audit_log WHERE organization_id=p_org AND request_id=p_flow;
    argument_handle := CASE WHEN p_variant='wrong_handle' THEN decode(repeat('ff',32),'hex')
                            WHEN p_variant='null_handle' THEN NULL ELSE before_row.handle_digest END;
    argument_claim := CASE WHEN p_variant='wrong_claim' THEN gen_random_uuid()
                           WHEN p_variant='old_result' THEN current_setting('test.a07_old_claim')::uuid
                           WHEN p_variant='null_claim' THEN NULL ELSE before_row.claim_id END;
    argument_version := CASE WHEN p_variant='wrong_version' THEN before_row.version-1
                             WHEN p_variant='old_result' THEN current_setting('test.a07_old_version')::bigint
                             WHEN p_variant='null_version' THEN NULL ELSE before_row.version END;
    argument_password := CASE WHEN p_variant='wrong_credential' THEN before_row.password_credential_id+100000
                              ELSE before_row.password_credential_id END;
    argument_factor := CASE WHEN p_variant='wrong_factor' THEN before_row.factor_credential_id+100000
                            ELSE before_row.factor_credential_id END;
    SELECT mfa_factor_id INTO argument_factor_uuid FROM faceaccess.user_credential
        WHERE organization_id=p_org AND credential_id=before_row.factor_credential_id;
    IF p_variant='wrong_factor_uuid' OR p_operation='store' THEN argument_factor_uuid := gen_random_uuid(); END IF;
    IF p_variant='same_next_handle' THEN argument_next := argument_handle; END IF;
    argument_reason := CASE WHEN p_variant='unavailable' THEN 'VERIFIER_UNAVAILABLE'
        WHEN p_variant='wrong_reason' THEN 'UNKNOWN'
        WHEN p_operation='password_failure' THEN 'BAD_PASSWORD' ELSE 'BAD_TOTP' END;

    IF p_operation IN ('password_claim','password_success','password_failure') THEN
        SET LOCAL ROLE faceaccess_admin_password_verifier;
    ELSIF p_operation='close_timeout' THEN
        SET LOCAL ROLE faceaccess_activation_approval;
    ELSE
        SET LOCAL ROLE faceaccess_admin_mfa_verifier;
    END IF;

    CASE p_operation
        WHEN 'password_claim' THEN
            SELECT * INTO STRICT result FROM faceaccess_api.claim_initial_admin_password(p_org,p_flow,argument_handle);
            claim_kind_expected := 'PASSWORD';
        WHEN 'password_success' THEN
            SELECT * INTO STRICT result FROM faceaccess_api.record_initial_admin_password_verified(
                p_org,p_flow,argument_handle,argument_version,argument_claim,argument_password,argument_next);
        WHEN 'password_failure' THEN
            SELECT * INTO STRICT result FROM faceaccess_api.record_initial_admin_password_failure(
                p_org,p_flow,argument_handle,argument_version,argument_claim,argument_password,argument_reason);
        WHEN 'setup_claim' THEN
            SELECT * INTO STRICT result FROM faceaccess_api.claim_initial_admin_totp_setup(p_org,p_flow,argument_handle);
            claim_kind_expected := 'TOTP_SETUP';
        WHEN 'store' THEN
            SELECT * INTO STRICT result FROM faceaccess_api.store_initial_admin_totp(p_org,p_flow,
                argument_handle,argument_version,argument_claim,argument_factor_uuid,
                decode('010100000001'||repeat('00',49),'hex'),'synthetic-reference');
        WHEN 'totp_claim' THEN
            SELECT * INTO STRICT result FROM faceaccess_api.claim_initial_admin_totp_verification(p_org,p_flow,argument_handle);
            claim_kind_expected := 'TOTP_VERIFY';
        WHEN 'totp_failure' THEN
            SELECT * INTO STRICT result FROM faceaccess_api.record_initial_admin_totp_failure(
                p_org,p_flow,argument_handle,argument_version,argument_claim,argument_factor,argument_factor_uuid,argument_reason);
        WHEN 'close_timeout' THEN
            SELECT * INTO STRICT result FROM faceaccess_api.close_initial_admin_activation(
                p_org,p_flow,argument_version,'CLAIM_TIMEOUT',NULL,NULL);
        ELSE RAISE EXCEPTION 'Unknown A07 fixture operation';
    END CASE;
    RESET ROLE;

    SELECT * INTO STRICT after_row FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=p_org AND flow_id=p_flow;
    IF result.code IS DISTINCT FROM p_expected OR after_row.version IS DISTINCT FROM before_row.version+p_delta THEN
        RAISE EXCEPTION 'A07 acceptance failure: % (expected % version delta %, actual % version delta %)',
            p_label,p_expected,p_delta,result.code,after_row.version-before_row.version;
    END IF;

    IF p_delta=0 THEN
        IF before_row IS DISTINCT FROM after_row OR before_credentials IS DISTINCT FROM pg_temp.credential_state(p_org)
            OR before_audit<>(SELECT count(*) FROM faceaccess.audit_log WHERE organization_id=p_org AND request_id=p_flow) THEN
            RAISE EXCEPTION 'A07 denied/busy operation changed state, credential counters or audit: %',p_label;
        END IF;
    ELSE
        IF after_row.challenge_attempts<>before_row.challenge_attempts
            OR after_row.password_attempts<>before_row.password_attempts+(CASE WHEN p_operation='password_claim' THEN 1 ELSE 0 END)
            OR after_row.totp_attempts<>before_row.totp_attempts+(CASE WHEN p_operation='totp_claim' THEN 1 ELSE 0 END) THEN
            RAISE EXCEPTION 'A07 attempt charged outside exact claim admission: %',p_label;
        END IF;
        IF p_expected='CLAIMED' THEN
            SELECT occurred_at INTO STRICT claim_time FROM faceaccess.audit_log WHERE organization_id=p_org AND request_id=p_flow
                AND action='initial_admin_activation_claimed' AND metadata->'version'=to_jsonb(after_row.version);
            IF (after_row.claim_kind=claim_kind_expected AND after_row.claim_id IS NOT NULL
                AND after_row.claim_id IS DISTINCT FROM before_row.claim_id
                AND after_row.claim_id=result.claim_id AND after_row.version=result.version
                AND after_row.claim_expires_at=result.claim_expires_at
                AND after_row.claim_expires_at=least(claim_time+interval '30 seconds',after_row.expires_at,after_row.password_valid_until)
                AND after_row.state=before_row.state AND before_credentials IS NOT DISTINCT FROM pg_temp.credential_state(p_org)) IS NOT TRUE THEN
                RAISE EXCEPTION 'A07 exact claim admission or deadline mismatch: %',p_label;
            END IF;
        ELSIF after_row.claim_id IS NOT NULL OR after_row.claim_kind IS NOT NULL OR after_row.claim_expires_at IS NOT NULL THEN
            RAISE EXCEPTION 'A07 result did not consume claim: %',p_label;
        END IF;
        IF after_row.closed_at IS NOT NULL AND
            (after_row.challenge_digest IS NOT NULL OR after_row.handle_digest IS NOT NULL) THEN
            RAISE EXCEPTION 'A07 terminal row retained digest material: %',p_label;
        END IF;
    END IF;
    RAISE NOTICE 'A07 passed: %',p_label;
END;
$test$;

-- A03 already checked structural guard transitions. A06 checked one-time challenge consumption.
-- Remaining A07 checks exercise the exact committed API transitions and bound proof results.
SELECT pg_temp.expect_operation('wrong-phase TOTP setup before password',:a_organization_id,:'a_flow','setup_claim','DENIED',0);
SELECT pg_temp.expect_operation('wrong-phase TOTP verification before password',:a_organization_id,:'a_flow','totp_claim','DENIED',0);
SELECT pg_temp.expect_operation('wrong password claim handle',:a_organization_id,:'a_flow','password_claim','DENIED',0,'wrong_handle');
SELECT pg_temp.expect_operation('missing password claim handle',:a_organization_id,:'a_flow','password_claim','DENIED',0,'null_handle');
SELECT pg_temp.expect_operation('password claim charged before proof',:a_organization_id,:'a_flow','password_claim','CLAIMED',1);
SELECT set_config('test.a07_old_claim',claim_id::text,false),
    set_config('test.a07_old_version',version::text,false) FROM faceaccess_auth_internal.initial_admin_activation_flow
    WHERE organization_id=:a_organization_id AND flow_id=:'a_flow' \gset
SELECT pg_temp.expect_operation('competing password claim busy',:a_organization_id,:'a_flow','password_claim','BUSY',0);
SELECT pg_temp.expect_operation('password result wrong claim',:a_organization_id,:'a_flow','password_success','DENIED',0,'wrong_claim');
SELECT pg_temp.expect_operation('password result missing claim',:a_organization_id,:'a_flow','password_success','DENIED',0,'null_claim');
SELECT pg_temp.expect_operation('password result stale version',:a_organization_id,:'a_flow','password_success','DENIED',0,'wrong_version');
SELECT pg_temp.expect_operation('password result missing version',:a_organization_id,:'a_flow','password_success','DENIED',0,'null_version');
SELECT pg_temp.expect_operation('password result wrong handle',:a_organization_id,:'a_flow','password_success','DENIED',0,'wrong_handle');
SELECT pg_temp.expect_operation('password result wrong credential',:a_organization_id,:'a_flow','password_success','DENIED',0,'wrong_credential');
SELECT pg_temp.expect_operation('password result unchanged next handle',:a_organization_id,:'a_flow','password_success','DENIED',0,'same_next_handle');
SELECT pg_temp.expect_operation('password failure wrong claim',:a_organization_id,:'a_flow','password_failure','DENIED',0,'wrong_claim');
SELECT pg_temp.expect_operation('password failure stale version',:a_organization_id,:'a_flow','password_failure','DENIED',0,'wrong_version');
SELECT pg_temp.expect_operation('password failure unknown reason',:a_organization_id,:'a_flow','password_failure','DENIED',0,'wrong_reason');

CREATE FUNCTION pg_temp.replace_flow(p_row faceaccess_auth_internal.initial_admin_activation_flow)
RETURNS void LANGUAGE plpgsql AS $test$
BEGIN
    -- Only for rolled-back synthetic time fixtures: preserve binding and state without disabling triggers.
    DELETE FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE flow_id=p_row.flow_id;
    INSERT INTO faceaccess_auth_internal.initial_admin_activation_flow SELECT (p_row).*;
END;
$test$;

BEGIN;
DO $expired$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    test_case record;
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=current_setting('test.a07_a_org')::bigint AND flow_id=current_setting('test.a07_a_flow')::uuid;
    FOR test_case IN SELECT * FROM (VALUES
        ('expired password claim cannot be taken over','password_claim','DENIED',0),
        ('expired password success result','password_success','DENIED',0),
        ('expired password failure result','password_failure','DENIED',0),
        ('expired password claim terminal closure','close_timeout','CLOSED',1)
    ) AS cases(label,op,code,delta) LOOP
        BEGIN
            f.claim_expires_at := clock_timestamp()-interval '1 microsecond';
            PERFORM pg_temp.replace_flow(f);
            PERFORM pg_temp.expect_operation(test_case.label,f.organization_id,f.flow_id,test_case.op,test_case.code,test_case.delta);
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back aged claim fixture';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
    END LOOP;
END;
$expired$;
ROLLBACK;

SELECT pg_temp.expect_operation('bad password result consumes exact claim',:a_organization_id,:'a_flow','password_failure','DENIED',1);
DO $password_failure$
BEGIN
    IF (SELECT failed_attempts FROM faceaccess.user_credential WHERE organization_id=current_setting('test.a07_a_org')::bigint AND credential_type='PASSWORD') <> 1 THEN
        RAISE EXCEPTION 'A07 password failure was not durably recorded';
    END IF;
END;
$password_failure$;
SELECT pg_temp.expect_operation('new password claim after failure',:a_organization_id,:'a_flow','password_claim','CLAIMED',1);
SELECT pg_temp.expect_operation('earlier consumed password result cannot replace current claim',:a_organization_id,:'a_flow','password_success','DENIED',0,'old_result');
SELECT pg_temp.expect_operation('verified password clears lock and rotates handle',:a_organization_id,:'a_flow','password_success','ADVANCED',1);
DO $password_success$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=current_setting('test.a07_a_org')::bigint AND flow_id=current_setting('test.a07_a_flow')::uuid;
    IF (f.state='PASSWORD_VERIFIED' AND f.password_attempts=2
        AND f.password_valid_until=least(f.expires_at,f.password_verified_at+interval '5 minutes')
        AND f.handle_digest=decode(repeat('cc',32),'hex')) IS NOT TRUE
        OR NOT EXISTS (SELECT FROM faceaccess.user_credential WHERE organization_id=f.organization_id
            AND credential_id=f.password_credential_id AND failed_attempts=0 AND locked_until IS NULL
            AND last_used_at=f.password_verified_at) THEN
        RAISE EXCEPTION 'A07 password proof did not reset exact credential and bound state';
    END IF;
END;
$password_success$;

SELECT pg_temp.expect_operation('password claim cannot restart verified stage',:a_organization_id,:'a_flow','password_claim','DENIED',0);
SELECT pg_temp.expect_operation('password success replay in later stage',:a_organization_id,:'a_flow','password_success','DENIED',0);
BEGIN;
DO $proof_deadline$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    test_case record;
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=current_setting('test.a07_a_org')::bigint AND flow_id=current_setting('test.a07_a_flow')::uuid;
    FOR test_case IN SELECT * FROM (VALUES
        ('setup claim clipped to imminent password-proof deadline',interval '2 seconds','CLAIMED',1),
        ('setup claim at or after expired password proof',interval '0 seconds','DENIED',0)
    ) AS cases(label,offset_time,code,delta) LOOP
        BEGIN
            f.password_valid_until := clock_timestamp()+test_case.offset_time;
            f.password_verified_at := f.password_valid_until-interval '5 minutes';
            f.identity_verified_at := f.password_verified_at-interval '1 second';
            f.created_at := f.identity_verified_at-interval '1 second';
            f.expires_at := f.created_at+interval '10 minutes';
            PERFORM pg_temp.replace_flow(f);
            PERFORM pg_temp.expect_operation(test_case.label,f.organization_id,f.flow_id,'setup_claim',test_case.code,test_case.delta);
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back aged proof fixture';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
    END LOOP;
END;
$proof_deadline$;
ROLLBACK;

SELECT pg_temp.expect_operation('one TOTP setup claim without verification attempt',:a_organization_id,:'a_flow','setup_claim','CLAIMED',1);
SELECT pg_temp.expect_operation('second live setup claim busy',:a_organization_id,:'a_flow','setup_claim','BUSY',0);
SELECT pg_temp.expect_operation('setup result stale version',:a_organization_id,:'a_flow','store','DENIED',0,'wrong_version');
SELECT pg_temp.expect_operation('setup result wrong claim',:a_organization_id,:'a_flow','store','DENIED',0,'wrong_claim');
SELECT pg_temp.expect_operation('setup result wrong handle',:a_organization_id,:'a_flow','store','DENIED',0,'wrong_handle');
BEGIN;
DO $expired_setup$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    test_case record;
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=current_setting('test.a07_a_org')::bigint AND flow_id=current_setting('test.a07_a_flow')::uuid;
    FOR test_case IN SELECT * FROM (VALUES
        ('expired setup claim cannot be taken over','setup_claim'),
        ('expired setup store result','store')
    ) AS cases(label,op) LOOP
        BEGIN
            f.claim_expires_at := clock_timestamp()-interval '1 microsecond';
            PERFORM pg_temp.replace_flow(f);
            PERFORM pg_temp.expect_operation(test_case.label,f.organization_id,f.flow_id,test_case.op,'DENIED',0);
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back aged setup claim';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
    END LOOP;
END;
$expired_setup$;
ROLLBACK;
BEGIN;
SELECT pg_temp.expect_operation('unavailable setup verifier closes without factor',:a_organization_id,:'a_flow',
    'totp_failure','DENIED',1,'unavailable');
DO $setup_failure$
BEGIN
    IF NOT EXISTS (SELECT FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE organization_id=current_setting('test.a07_a_org')::bigint
        AND flow_id=current_setting('test.a07_a_flow')::uuid AND state='CANCELLED'
        AND close_reason='VERIFIER_UNAVAILABLE' AND factor_credential_id IS NULL AND totp_attempts=0)
        OR EXISTS (SELECT FROM faceaccess.user_credential WHERE organization_id=current_setting('test.a07_a_org')::bigint
            AND (credential_type='TOTP' OR failed_attempts<>0)) THEN
        RAISE EXCEPTION 'A07 setup infrastructure failure created a factor or charged a failure';
    END IF;
END;
$setup_failure$;
ROLLBACK;
SELECT pg_temp.expect_operation('store exact setup claim',:a_organization_id,:'a_flow','store','ADVANCED',1);
SELECT pg_temp.expect_operation('setup cannot restart pending factor stage',:a_organization_id,:'a_flow','setup_claim','DENIED',0);
SELECT pg_temp.expect_operation('wrong handle TOTP verification claim',:a_organization_id,:'a_flow','totp_claim','DENIED',0,'wrong_handle');

BEGIN;
DO $claim_deadlines$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    test_case record;
BEGIN
    FOR test_case IN SELECT * FROM (VALUES
        ('password claim clipped to imminent flow expiry','test.a07_b_org','test.a07_b_flow','password_claim',interval '2 seconds','CLAIMED',1),
        ('password claim at or after flow expiry','test.a07_b_org','test.a07_b_flow','password_claim',interval '0 seconds','DENIED',0),
        ('TOTP claim clipped to imminent proof expiry','test.a07_a_org','test.a07_a_flow','totp_claim',interval '2 seconds','CLAIMED',1),
        ('TOTP claim at or after proof expiry','test.a07_a_org','test.a07_a_flow','totp_claim',interval '0 seconds','DENIED',0)
    ) AS cases(label,org_key,flow_key,op,offset_time,code,delta) LOOP
        BEGIN
            SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
                WHERE organization_id=current_setting(test_case.org_key)::bigint AND flow_id=current_setting(test_case.flow_key)::uuid;
            IF test_case.op='password_claim' THEN
                f.expires_at := clock_timestamp()+test_case.offset_time;
                f.created_at := f.expires_at-interval '10 minutes';
                f.identity_verified_at := f.created_at+interval '1 minute';
            ELSE
                f.password_valid_until := clock_timestamp()+test_case.offset_time;
                f.password_verified_at := f.password_valid_until-interval '5 minutes';
                f.identity_verified_at := f.password_verified_at-interval '1 second';
                f.created_at := f.identity_verified_at-interval '1 second';
                f.expires_at := f.created_at+interval '10 minutes';
            END IF;
            PERFORM pg_temp.replace_flow(f);
            PERFORM pg_temp.expect_operation(test_case.label,f.organization_id,f.flow_id,test_case.op,test_case.code,test_case.delta);
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back simulated deadline';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
    END LOOP;
END;
$claim_deadlines$;
ROLLBACK;

-- Synthetic historical terminal rows exercise subject budgets across reissue without sleeping for a full window.
CREATE FUNCTION pg_temp.add_history(p_row faceaccess_auth_internal.initial_admin_activation_flow,
    p_password_attempts integer,p_totp_attempts integer,p_age interval)
RETURNS void LANGUAGE plpgsql AS $test$
BEGIN
    p_row.flow_id := gen_random_uuid();
    p_row.state := 'CANCELLED';
    p_row.close_reason := 'OPERATOR_CANCEL';
    p_row.expires_at := clock_timestamp()-p_age;
    p_row.created_at := p_row.expires_at-interval '10 minutes';
    p_row.closed_at := p_row.expires_at-interval '1 second';
    p_row.challenge_digest := NULL;
    p_row.handle_digest := NULL;
    p_row.claim_id := NULL;
    p_row.claim_kind := NULL;
    p_row.claim_expires_at := NULL;
    p_row.identity_verified_at := NULL;
    p_row.password_verified_at := NULL;
    p_row.password_valid_until := NULL;
    p_row.factor_credential_id := NULL;
    p_row.password_attempts := p_password_attempts;
    p_row.totp_attempts := p_totp_attempts;
    INSERT INTO faceaccess_auth_internal.initial_admin_activation_flow SELECT (p_row).*;
END;
$test$;

BEGIN;
DO $subject_limits$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    test_case record;
BEGIN
    FOR test_case IN SELECT * FROM (VALUES
        ('password prior-flow budget still exhausted','test.a07_b_org','test.a07_b_flow','password_claim',5,0,interval '4 minutes 59 seconds','DENIED',0),
        ('password prior-flow budget outside window','test.a07_b_org','test.a07_b_flow','password_claim',5,0,interval '5 minutes 1 second','CLAIMED',1),
        ('TOTP prior-flow budget still exhausted','test.a07_a_org','test.a07_a_flow','totp_claim',0,5,interval '4 minutes 59 seconds','DENIED',0),
        ('TOTP prior-flow budget outside window','test.a07_a_org','test.a07_a_flow','totp_claim',0,5,interval '5 minutes 1 second','CLAIMED',1)
    ) AS cases(label,org_key,flow_key,op,password_count,totp_count,age,code,delta) LOOP
        BEGIN
            SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
                WHERE organization_id=current_setting(test_case.org_key)::bigint AND flow_id=current_setting(test_case.flow_key)::uuid;
            PERFORM pg_temp.add_history(f,test_case.password_count,test_case.totp_count,test_case.age);
            PERFORM pg_temp.expect_operation(test_case.label,f.organization_id,f.flow_id,test_case.op,test_case.code,test_case.delta);
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back historical budget fixture';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
    END LOOP;
END;
$subject_limits$;
ROLLBACK;

BEGIN;
DO $claim_locks$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    test_case record;
    affected_id bigint;
BEGIN
    FOR test_case IN SELECT * FROM (VALUES
        ('PASSWORD','test.a07_b_org','test.a07_b_flow','password_claim'),
        ('TOTP','test.a07_a_org','test.a07_a_flow','totp_claim')
    ) AS cases(kind,org_key,flow_key,op) LOOP
        SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
            WHERE organization_id=current_setting(test_case.org_key)::bigint AND flow_id=current_setting(test_case.flow_key)::uuid;
        affected_id := CASE WHEN test_case.kind='PASSWORD' THEN f.password_credential_id ELSE f.factor_credential_id END;
        BEGIN
            UPDATE faceaccess.user_credential SET failed_attempts=5,locked_until=clock_timestamp()+interval '30 seconds'
                WHERE organization_id=f.organization_id AND credential_id=affected_id;
            PERFORM pg_temp.expect_operation(test_case.kind||' live lock denies claim without extending lock',
                f.organization_id,f.flow_id,test_case.op,'DENIED',0);
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back live lock fixture';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
        BEGIN
            UPDATE faceaccess.user_credential SET failed_attempts=5,locked_until=clock_timestamp()-interval '1 second'
                WHERE organization_id=f.organization_id AND credential_id=affected_id;
            PERFORM pg_temp.expect_operation(test_case.kind||' expired lock permits claim without resetting counter',
                f.organization_id,f.flow_id,test_case.op,'CLAIMED',1);
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back elapsed lock fixture';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
    END LOOP;
END;
$claim_locks$;
ROLLBACK;

SELECT pg_temp.expect_operation('TOTP claim charged before proof',:a_organization_id,:'a_flow','totp_claim','CLAIMED',1);
SELECT pg_temp.expect_operation('competing TOTP claim busy',:a_organization_id,:'a_flow','totp_claim','BUSY',0);
SELECT pg_temp.expect_operation('TOTP failure wrong claim',:a_organization_id,:'a_flow','totp_failure','DENIED',0,'wrong_claim');
SELECT pg_temp.expect_operation('TOTP failure stale version',:a_organization_id,:'a_flow','totp_failure','DENIED',0,'wrong_version');
SELECT pg_temp.expect_operation('TOTP failure wrong handle',:a_organization_id,:'a_flow','totp_failure','DENIED',0,'wrong_handle');
SELECT pg_temp.expect_operation('TOTP failure wrong credential',:a_organization_id,:'a_flow','totp_failure','DENIED',0,'wrong_factor');
SELECT pg_temp.expect_operation('TOTP failure wrong factor UUID',:a_organization_id,:'a_flow','totp_failure','DENIED',0,'wrong_factor_uuid');
BEGIN;
DO $expired_totp$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=current_setting('test.a07_a_org')::bigint AND flow_id=current_setting('test.a07_a_flow')::uuid;
    BEGIN
        f.claim_expires_at := clock_timestamp()-interval '1 microsecond';
        PERFORM pg_temp.replace_flow(f);
        PERFORM pg_temp.expect_operation('expired TOTP claim cannot be taken over',f.organization_id,f.flow_id,'totp_claim','DENIED',0);
        RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back aged TOTP claim';
    EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
    END;
    BEGIN
        PERFORM pg_temp.replace_flow(f);
        PERFORM pg_temp.expect_operation('expired TOTP failure result',f.organization_id,f.flow_id,'totp_failure','DENIED',0);
        RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back aged TOTP claim';
    EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
    END;
END;
$expired_totp$;
ROLLBACK;

-- Prepare password claim B for independent durable lock progression fixtures.
SELECT pg_temp.expect_operation('password claim for lock progression',:b_organization_id,:'b_flow','password_claim','CLAIMED',1);
BEGIN;
DO $locks$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    test_case record;
    affected_id bigint;
    actual_failures integer;
    actual_lock timestamptz;
    audited_at timestamptz;
BEGIN
    FOR test_case IN
        SELECT * FROM (VALUES
            ('PASSWORD','test.a07_b_org','test.a07_b_flow','password_failure'),
            ('TOTP','test.a07_a_org','test.a07_a_flow','totp_failure')
        ) AS cases(kind,org_key,flow_key,op)
    LOOP
        SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
            WHERE organization_id=current_setting(test_case.org_key)::bigint AND flow_id=current_setting(test_case.flow_key)::uuid;
        affected_id := CASE WHEN test_case.kind='PASSWORD' THEN f.password_credential_id ELSE f.factor_credential_id END;
        BEGIN
            DELETE FROM faceaccess.role_capability WHERE organization_id=f.organization_id AND role_id=f.role_id
                AND capability_code='manage_users';
            PERFORM pg_temp.expect_operation(test_case.kind||' result rechecks role after claim',f.organization_id,f.flow_id,test_case.op,'DENIED',0);
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back stale role fixture';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
        BEGIN
            UPDATE faceaccess.user_credential SET revoked_at=clock_timestamp()
                WHERE organization_id=f.organization_id AND credential_id=affected_id;
            PERFORM pg_temp.expect_operation(test_case.kind||' result rechecks revoked credential after claim',f.organization_id,f.flow_id,test_case.op,'DENIED',0);
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back stale credential fixture';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
        BEGIN
            PERFORM pg_temp.add_history(f,CASE WHEN test_case.kind='PASSWORD' THEN 4 ELSE 0 END,
                CASE WHEN test_case.kind='TOTP' THEN 4 ELSE 0 END,interval '1 minute');
            PERFORM pg_temp.expect_operation(test_case.kind||' fifth subject attempt closes flow across reissue',
                f.organization_id,f.flow_id,test_case.op,'DENIED',1);
            IF NOT EXISTS (SELECT FROM faceaccess_auth_internal.initial_admin_activation_flow
                WHERE flow_id=f.flow_id AND state='CANCELLED' AND close_reason='ATTEMPT_LIMIT') THEN
                RAISE EXCEPTION 'A07 subject budget exhaustion did not close the flow';
            END IF;
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back cumulative attempt fixture';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
        -- A concurrent lock change must deny an already admitted failure result; locked hits cannot extend it.
        BEGIN
            UPDATE faceaccess.user_credential SET failed_attempts=5,locked_until=clock_timestamp()+interval '30 seconds'
                WHERE organization_id=f.organization_id AND credential_id=affected_id;
            PERFORM pg_temp.expect_operation(test_case.kind||' result rechecks live credential lock',f.organization_id,f.flow_id,test_case.op,'DENIED',0);
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back active lock fixture';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
        -- Simulate prior real failures and elapsed locks. Actual result routines must calculate each new deadline.
        FOR previous_count IN 4..10 LOOP
            BEGIN
                UPDATE faceaccess.user_credential SET failed_attempts=previous_count,locked_until=clock_timestamp()-interval '1 second'
                    WHERE organization_id=f.organization_id AND credential_id=affected_id;
                PERFORM pg_temp.expect_operation(test_case.kind||' expired lock progression from '||previous_count,
                    f.organization_id,f.flow_id,test_case.op,'DENIED',1);
                SELECT failed_attempts,locked_until INTO STRICT actual_failures,actual_lock FROM faceaccess.user_credential
                    WHERE organization_id=f.organization_id AND credential_id=affected_id;
                SELECT occurred_at INTO STRICT audited_at FROM faceaccess.audit_log
                    WHERE organization_id=f.organization_id AND request_id=f.flow_id
                      AND action='initial_admin_activation_failed' AND metadata->'version'=to_jsonb(f.version+1);
                IF actual_failures<>least(previous_count+1,10)
                   OR actual_lock IS DISTINCT FROM audited_at+make_interval(secs=>
                        (ARRAY[30,60,120,240,480,900,900])[previous_count-3]) THEN
                    RAISE EXCEPTION 'A07 credential lock duration or failure saturation mismatch';
                END IF;
                RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back historical lock fixture';
            EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
            END;
        END LOOP;
        BEGIN
            PERFORM pg_temp.expect_operation(test_case.kind||' verifier unavailable closes without credential failure',
                f.organization_id,f.flow_id,test_case.op,'DENIED',1,'unavailable');
            IF NOT EXISTS (SELECT FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE flow_id=f.flow_id
                AND state='CANCELLED' AND close_reason='VERIFIER_UNAVAILABLE')
               OR EXISTS (SELECT FROM faceaccess.user_credential WHERE organization_id=f.organization_id AND credential_id=affected_id
                AND failed_attempts<>0) THEN
                RAISE EXCEPTION 'A07 unavailable verifier charged a credential or failed to close';
            END IF;
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back infrastructure failure fixture';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
    END LOOP;
END;
$locks$;
ROLLBACK;

-- Exercise actual per-flow TOTP attempt accounting and terminal closure.
SELECT pg_temp.expect_operation('bad TOTP result consumes first claim',:a_organization_id,:'a_flow','totp_failure','DENIED',1);
SELECT pg_temp.expect_operation('TOTP attempt 2',:a_organization_id,:'a_flow','totp_claim','CLAIMED',1);
SELECT pg_temp.expect_operation('bad TOTP 2',:a_organization_id,:'a_flow','totp_failure','DENIED',1);
SELECT pg_temp.expect_operation('TOTP attempt 3',:a_organization_id,:'a_flow','totp_claim','CLAIMED',1);
SELECT pg_temp.expect_operation('bad TOTP 3',:a_organization_id,:'a_flow','totp_failure','DENIED',1);
SELECT pg_temp.expect_operation('TOTP attempt 4',:a_organization_id,:'a_flow','totp_claim','CLAIMED',1);
SELECT pg_temp.expect_operation('bad TOTP 4',:a_organization_id,:'a_flow','totp_failure','DENIED',1);
SELECT pg_temp.expect_operation('TOTP attempt 5',:a_organization_id,:'a_flow','totp_claim','CLAIMED',1);
SELECT pg_temp.expect_operation('bad TOTP 5 closes exhausted flow',:a_organization_id,:'a_flow','totp_failure','DENIED',1);
SELECT pg_temp.expect_operation('terminal TOTP flow refuses claim',:a_organization_id,:'a_flow','totp_claim','DENIED',0);

DO $terminal$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=current_setting('test.a07_a_org')::bigint AND flow_id=current_setting('test.a07_a_flow')::uuid;
    IF (f.state='CANCELLED' AND f.close_reason='ATTEMPT_LIMIT' AND f.totp_attempts=5
        AND f.challenge_digest IS NULL AND f.handle_digest IS NULL AND f.claim_id IS NULL) IS NOT TRUE
        OR NOT EXISTS (SELECT FROM faceaccess.user_credential WHERE organization_id=f.organization_id
            AND credential_id=f.factor_credential_id AND failed_attempts=5 AND locked_until IS NOT NULL
            AND mfa_last_counter IS NULL AND mfa_enrolled_at IS NULL)
        OR NOT EXISTS (SELECT FROM faceaccess.user_credential WHERE organization_id=f.organization_id
            AND credential_id=f.password_credential_id AND failed_attempts=0 AND locked_until IS NULL)
        OR (SELECT count(*) FROM faceaccess.audit_log WHERE organization_id=f.organization_id AND request_id=f.flow_id
            AND action='initial_admin_activation_failed' AND metadata->>'phase'='TOTP_VERIFY' AND metadata->>'reason'='BAD_TOTP') <> 5 THEN
        RAISE EXCEPTION 'A07 TOTP attempt limit or exact credential isolation failed';
    END IF;
END;
$terminal$;

-- Previous actual five-password-failure test and real 30-second claim expiry remain valid A07 evidence.
\echo A07 claim binding, exact versions, deadlines, subject budgets, credential locks and terminal cleanup passed.
