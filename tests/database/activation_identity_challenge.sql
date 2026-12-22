\set ON_ERROR_STOP on
DO $guard$
BEGIN
    IF current_database() <> 'faceaccess_role_test'
       OR current_setting('server_version_num') <> '170012'
       OR current_setting('data_directory') NOT LIKE '%faceaccess-pg-test-%' THEN
        RAISE EXCEPTION 'A06 requires the disposable PostgreSQL 17.12 harness';
    END IF;
END;
$guard$;

-- Same synthetic provisioning/enrollment pattern as the focused A05 suite.
SELECT gen_random_uuid() AS prov, gen_random_uuid() AS approval, gen_random_uuid() AS flow,
       gen_random_uuid() AS evidence, gen_random_uuid() AS proofing, gen_random_uuid() AS approving \gset a_
SET ROLE faceaccess_provisioning;
SELECT * FROM faceaccess_api.provision_organization(
    'Challenge fixture a', 'a06-challenge-a', 'Synthetic', 'Test', 'Admin', 'admin', :'a_prov') \gset a_
SELECT faceaccess_api.authorize_initial_admin_enrollment(:a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval');
RESET ROLE;
SET ROLE faceaccess_authentication;
SELECT faceaccess_api.enroll_initial_admin_password(
    :a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval',
    '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A',22) || '$' || repeat('A',43));
RESET ROLE;
SELECT gen_random_uuid() AS prov, gen_random_uuid() AS approval, gen_random_uuid() AS flow,
       gen_random_uuid() AS evidence, gen_random_uuid() AS proofing, gen_random_uuid() AS approving \gset b_
SET ROLE faceaccess_provisioning;
SELECT * FROM faceaccess_api.provision_organization(
    'Challenge fixture b', 'a06-challenge-b', 'Synthetic', 'Test', 'Admin', 'admin', :'b_prov') \gset b_
SELECT faceaccess_api.authorize_initial_admin_enrollment(:b_organization_id,:b_administrator_user_id,:'b_prov',:'b_approval');
RESET ROLE;
SET ROLE faceaccess_authentication;
SELECT faceaccess_api.enroll_initial_admin_password(
    :b_organization_id,:b_administrator_user_id,:'b_prov',:'b_approval',
    '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A',22) || '$' || repeat('A',43));
RESET ROLE;

-- Repeated raw bytes are public fixture values only, for deterministic purpose/tenant/flow binding checks.
CREATE FUNCTION pg_temp.bound_digest(p_label text, p_org bigint, p_flow uuid)
RETURNS bytea LANGUAGE sql IMMUTABLE AS $test$
    SELECT sha256(convert_to(p_label,'UTF8') || int8send(p_org) || uuid_send(p_flow)
        || decode(repeat('ab',32),'hex'));
$test$;

CREATE FUNCTION pg_temp.expect_issue(p_label text, p_org bigint, p_user bigint, p_prov uuid,
    p_approval uuid, p_flow uuid, p_digest bytea, p_evidence uuid, p_proofing uuid, p_approving uuid, p_expected text)
RETURNS void LANGUAGE plpgsql AS $test$
DECLARE
    actual_code text;
    before_flows bigint;
    before_receipts bigint;
BEGIN
    SELECT count(*) INTO before_flows FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE organization_id=p_org;
    SELECT count(*) INTO before_receipts FROM faceaccess.audit_log
        WHERE organization_id=p_org AND action='initial_admin_activation_issued';
    SET LOCAL ROLE faceaccess_activation_approval;
    SELECT code INTO STRICT actual_code FROM faceaccess_api.issue_initial_admin_activation(
        p_org,p_flow,p_user,p_prov,p_approval,p_digest,p_evidence,p_proofing,p_approving,NULL,NULL);
    RESET ROLE;
    IF actual_code IS DISTINCT FROM p_expected THEN
        RAISE EXCEPTION 'A06 issue failure: % (expected %, actual %)',p_label,p_expected,actual_code;
    END IF;
    IF p_expected='DENIED' AND (
        (SELECT count(*) FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE organization_id=p_org) <> before_flows
        OR (SELECT count(*) FROM faceaccess.audit_log WHERE organization_id=p_org AND action='initial_admin_activation_issued') <> before_receipts
    ) THEN RAISE EXCEPTION 'A06 rejected issue created state: %',p_label; END IF;
    RAISE NOTICE 'A06 passed: %',p_label;
END;
$test$;

CREATE FUNCTION pg_temp.expect_redeem(p_label text, p_org bigint, p_flow uuid,
    p_digest bytea, p_handle bytea, p_expected text, p_attempt_delta integer)
RETURNS void LANGUAGE plpgsql AS $test$
DECLARE
    actual_code text;
    before_flow faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    after_flow faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    before_receipts bigint;
BEGIN
    SELECT * INTO before_flow FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=p_org AND flow_id=p_flow;
    SELECT count(*) INTO before_receipts FROM faceaccess.audit_log WHERE organization_id=p_org AND request_id=p_flow;
    SET LOCAL ROLE faceaccess_activation_approval;
    SELECT code INTO STRICT actual_code FROM faceaccess_api.redeem_initial_admin_activation(p_org,p_flow,p_digest,p_handle);
    RESET ROLE;
    IF actual_code IS DISTINCT FROM p_expected THEN
        RAISE EXCEPTION 'A06 redeem failure: % (expected %, actual %)',p_label,p_expected,actual_code;
    END IF;
    SELECT * INTO after_flow FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=p_org AND flow_id=p_flow;
    IF p_attempt_delta=0 THEN
        IF before_flow IS DISTINCT FROM after_flow
            OR (SELECT count(*) FROM faceaccess.audit_log WHERE organization_id=p_org AND request_id=p_flow) <> before_receipts THEN
            RAISE EXCEPTION 'A06 unadmitted request changed flow or audit state: %',p_label;
        END IF;
    ELSIF after_flow.challenge_attempts IS DISTINCT FROM before_flow.challenge_attempts+p_attempt_delta
          OR after_flow.version IS DISTINCT FROM before_flow.version+1 THEN
        RAISE EXCEPTION 'A06 accepted attempt did not charge its exact budget/version: %',p_label;
    END IF;
    RAISE NOTICE 'A06 passed: %',p_label;
END;
$test$;

-- All issue cases below use fresh transactions (the real API initializes transaction-local tenant context).
SELECT pg_temp.expect_issue('identical operator references',:a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval',
    :'a_flow',pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:a_organization_id,:'a_flow'),:'a_evidence',:'a_proofing',:'a_proofing','DENIED');
SELECT pg_temp.expect_issue('missing proofing operator',:a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval',
    :'a_flow',pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:a_organization_id,:'a_flow'),:'a_evidence',NULL,:'a_approving','DENIED');
SELECT pg_temp.expect_issue('nil approving operator',:a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval',
    :'a_flow',pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:a_organization_id,:'a_flow'),:'a_evidence',:'a_proofing','00000000-0000-0000-0000-000000000000','DENIED');
SELECT pg_temp.expect_issue('missing evidence reference',:a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval',
    :'a_flow',pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:a_organization_id,:'a_flow'),NULL,:'a_proofing',:'a_approving','DENIED');
SELECT pg_temp.expect_issue('nil evidence reference',:a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval',
    :'a_flow',pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:a_organization_id,:'a_flow'),'00000000-0000-0000-0000-000000000000',:'a_proofing',:'a_approving','DENIED');
SELECT pg_temp.expect_issue('missing enrollment approval',:a_organization_id,:a_administrator_user_id,:'a_prov',NULL,
    :'a_flow',pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:a_organization_id,:'a_flow'),:'a_evidence',:'a_proofing',:'a_approving','DENIED');
SELECT pg_temp.expect_issue('flow ID equals provisioning request',:a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval',
    :'a_prov',pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:a_organization_id,:'a_prov'),:'a_evidence',:'a_proofing',:'a_approving','DENIED');
SELECT pg_temp.expect_issue('flow ID equals enrollment request',:a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval',
    :'a_approval',pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:a_organization_id,:'a_approval'),:'a_evidence',:'a_proofing',:'a_approving','DENIED');
SELECT pg_temp.expect_issue('null issuance digest',:a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval',
    :'a_flow',NULL,:'a_evidence',:'a_proofing',:'a_approving','DENIED');
SELECT pg_temp.expect_issue('short issuance digest',:a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval',
    :'a_flow',decode(repeat('01',31),'hex'),:'a_evidence',:'a_proofing',:'a_approving','DENIED');
SELECT pg_temp.expect_issue('oversize issuance digest',:a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval',
    :'a_flow',decode(repeat('01',33),'hex'),:'a_evidence',:'a_proofing',:'a_approving','DENIED');

SELECT pg_temp.expect_issue('valid distinct operators and exact receipt',:a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval',
    :'a_flow',pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:a_organization_id,:'a_flow'),:'a_evidence',:'a_proofing',:'a_approving','CREATED');
SELECT pg_temp.expect_issue('duplicate issue UUID while open',:a_organization_id,:a_administrator_user_id,:'a_prov',:'a_approval',
    :'a_flow',pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:a_organization_id,:'a_flow'),:'a_evidence',:'a_proofing',:'a_approving','DENIED');
SELECT pg_temp.expect_issue('duplicate issue UUID from another eligible tenant',:b_organization_id,:b_administrator_user_id,:'b_prov',:'b_approval',
    :'a_flow',pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:b_organization_id,:'a_flow'),:'b_evidence',:'b_proofing',:'b_approving','DENIED');

SELECT set_config('test.a06_a_org',:'a_organization_id',false),
    set_config('test.a06_a_flow',:'a_flow',false),
    set_config('test.a06_a_evidence',:'a_evidence',false),
    set_config('test.a06_a_proofing',:'a_proofing',false),
    set_config('test.a06_a_approving',:'a_approving',false),
    set_config('test.a06_b_org',:'b_organization_id',false),
    set_config('test.a06_b_flow',:'b_flow',false),
    set_config('test.a06_b_approval',:'b_approval',false) \gset

DO $issued$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
    WHERE organization_id=current_setting('test.a06_a_org')::bigint AND flow_id=current_setting('test.a06_a_flow')::uuid;
    IF (f.state='CHALLENGE_PENDING' AND f.version=0 AND f.challenge_attempts=0
        AND f.expires_at=f.created_at+interval '10 minutes' AND f.identity_verified_at IS NULL
        AND f.handle_digest IS NULL AND f.identity_evidence_ref=current_setting('test.a06_a_evidence')::uuid
        AND f.proofing_operator_ref=current_setting('test.a06_a_proofing')::uuid
        AND f.approving_operator_ref=current_setting('test.a06_a_approving')::uuid
        AND f.challenge_digest=pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',f.organization_id,f.flow_id)) IS NOT TRUE
        OR (SELECT count(*) FROM faceaccess.audit_log a WHERE a.organization_id=f.organization_id
            AND a.request_id=f.flow_id AND a.action='initial_admin_activation_issued'
            AND a.outcome='SUCCESS' AND a.metadata->>'expires_at'::text IS NOT NULL
            AND (a.metadata->>'expires_at')::timestamptz=f.expires_at
            AND a.metadata->'identity_evidence_ref'=to_jsonb(f.identity_evidence_ref)
            AND a.metadata->'proofing_operator_ref'=to_jsonb(f.proofing_operator_ref)
            AND a.metadata->'approving_operator_ref'=to_jsonb(f.approving_operator_ref)) <> 1 THEN
        RAISE EXCEPTION 'A06 fixed issue deadline or bound approval receipt is invalid';
    END IF;
END;
$issued$;

SELECT pg_temp.expect_redeem('null challenge digest',:a_organization_id,:'a_flow',
    NULL,pg_temp.bound_digest('FA_ACT_HANDLE_V1',:a_organization_id,:'a_flow'),'DENIED',0);
SELECT pg_temp.expect_redeem('short challenge digest',:a_organization_id,:'a_flow',
    decode(repeat('01',31),'hex'),pg_temp.bound_digest('FA_ACT_HANDLE_V1',:a_organization_id,:'a_flow'),'DENIED',0);
SELECT pg_temp.expect_redeem('oversize challenge digest',:a_organization_id,:'a_flow',
    decode(repeat('01',33),'hex'),pg_temp.bound_digest('FA_ACT_HANDLE_V1',:a_organization_id,:'a_flow'),'DENIED',0);
SELECT pg_temp.expect_redeem('missing next handle digest',:a_organization_id,:'a_flow',
    pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:a_organization_id,:'a_flow'),NULL,'DENIED',0);
SELECT pg_temp.expect_redeem('short next handle digest',:a_organization_id,:'a_flow',
    pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:a_organization_id,:'a_flow'),decode(repeat('01',31),'hex'),'DENIED',0);
SELECT pg_temp.expect_redeem('oversize next handle digest',:a_organization_id,:'a_flow',
    pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:a_organization_id,:'a_flow'),decode(repeat('01',33),'hex'),'DENIED',0);
SELECT pg_temp.expect_redeem('unknown flow locator',:a_organization_id,gen_random_uuid(),
    pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:a_organization_id,:'a_flow'),
    pg_temp.bound_digest('FA_ACT_HANDLE_V1',:a_organization_id,:'a_flow'),'DENIED',0);
SELECT pg_temp.expect_redeem('wrong tenant-bound challenge digest',:a_organization_id,:'a_flow',
    pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:b_organization_id,:'a_flow'),
    pg_temp.bound_digest('FA_ACT_HANDLE_V1',:a_organization_id,:'a_flow'),'DENIED',1);
SELECT pg_temp.expect_redeem('wrong flow-bound challenge digest',:a_organization_id,:'a_flow',
    pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:a_organization_id,:'b_flow'),
    pg_temp.bound_digest('FA_ACT_HANDLE_V1',:a_organization_id,:'a_flow'),'DENIED',1);
SELECT pg_temp.expect_redeem('wrong purpose-bound challenge digest',:a_organization_id,:'a_flow',
    pg_temp.bound_digest('FA_ACT_HANDLE_V1',:a_organization_id,:'a_flow'),
    pg_temp.bound_digest('FA_ACT_HANDLE_V1',:a_organization_id,:'a_flow'),'DENIED',1);
SELECT pg_temp.expect_redeem('one-time valid challenge transition',:a_organization_id,:'a_flow',
    pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:a_organization_id,:'a_flow'),
    pg_temp.bound_digest('FA_ACT_HANDLE_V1',:a_organization_id,:'a_flow'),'ADVANCED',1);
SELECT pg_temp.expect_redeem('consumed challenge replay',:a_organization_id,:'a_flow',
    pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:a_organization_id,:'a_flow'),
    decode(repeat('ff',32),'hex'),'DENIED',0);
DO $redeemed$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
    WHERE organization_id=current_setting('test.a06_a_org')::bigint AND flow_id=current_setting('test.a06_a_flow')::uuid;
    IF (f.state='PASSWORD_PENDING' AND f.version=4 AND f.challenge_attempts=4 AND f.challenge_digest IS NULL
        AND f.handle_digest=pg_temp.bound_digest('FA_ACT_HANDLE_V1',f.organization_id,f.flow_id)
        AND f.identity_verified_at>=f.created_at AND f.identity_verified_at<f.expires_at
        AND f.password_verified_at IS NULL AND f.claim_id IS NULL AND f.closed_at IS NULL
        AND f.expires_at=f.created_at+interval '10 minutes') IS NOT TRUE
        OR (SELECT count(*) FROM faceaccess.audit_log WHERE organization_id=f.organization_id
            AND request_id=f.flow_id AND action='initial_admin_activation_identity_verified'
            AND metadata->'version'=to_jsonb(f.version) AND outcome='SUCCESS') <> 1
        OR (SELECT count(*) FROM faceaccess.audit_log WHERE organization_id=f.organization_id
            AND request_id=f.flow_id AND action='initial_admin_activation_failed'
            AND metadata->>'phase'='CHALLENGE' AND metadata->>'reason'='BAD_CHALLENGE') <> 3 THEN
        RAISE EXCEPTION 'A06 redemption state or correlated audit counts are incorrect';
    END IF;
END;
$redeemed$;

SELECT pg_temp.expect_issue('second valid tenant fixture',:b_organization_id,:b_administrator_user_id,:'b_prov',:'b_approval',
    :'b_flow',pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:b_organization_id,:'b_flow'),:'b_evidence',:'b_proofing',:'b_approving','CREATED');

-- The original record must remain eligible at redemption, even after successful issuance.
BEGIN;
DO $stale$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    test_case record;
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=current_setting('test.a06_b_org')::bigint AND flow_id=current_setting('test.a06_b_flow')::uuid;
    FOR test_case IN SELECT * FROM (VALUES
        ('password revoked after issue',format('UPDATE faceaccess.user_credential SET revoked_at=clock_timestamp() WHERE organization_id=%s AND credential_id=%s',f.organization_id,f.password_credential_id)),
        ('role capability removed after issue',format('DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND role_id=%s AND capability_code=''manage_users''',f.organization_id,f.role_id)),
        ('approval receipt missing after issue',format('DELETE FROM faceaccess.audit_log WHERE organization_id=%s AND action=''initial_admin_enrollment_authorized''',f.organization_id))
    ) AS cases(label,mutation) LOOP
        BEGIN
            EXECUTE test_case.mutation;
            PERFORM pg_temp.expect_redeem(test_case.label,f.organization_id,f.flow_id,f.challenge_digest,
                pg_temp.bound_digest('FA_ACT_HANDLE_V1',f.organization_id,f.flow_id),'DENIED',0);
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back synthetic stale record';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
    END LOOP;
END;
$stale$;
ROLLBACK;

-- Time fixtures replace only the isolated challenge row inside a subtransaction.
-- Retain the original 10-minute interval and use real PostgreSQL wall-clock comparisons.
BEGIN;
DO $deadline$
DECLARE
    original faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    aged faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    test_case record;
BEGIN
    SELECT * INTO STRICT original FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=current_setting('test.a06_b_org')::bigint AND flow_id=current_setting('test.a06_b_flow')::uuid;
    FOR test_case IN SELECT * FROM (VALUES
        ('challenge before deadline',interval '2 seconds','ADVANCED',1),
        ('challenge at or just past deadline',interval '0 seconds','DENIED',0),
        ('challenge after deadline',interval '-1 second','DENIED',0)
    ) AS cases(label,time_offset,expected,delta) LOOP
        BEGIN
            aged := original;
            aged.expires_at := clock_timestamp()+test_case.time_offset;
            aged.created_at := aged.expires_at-interval '10 minutes';
            DELETE FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE flow_id=original.flow_id;
            INSERT INTO faceaccess_auth_internal.initial_admin_activation_flow SELECT (aged).*;
            UPDATE faceaccess.audit_log SET metadata=jsonb_set(metadata,'{expires_at}',to_jsonb(aged.expires_at))
            WHERE organization_id=aged.organization_id AND request_id=aged.flow_id AND action='initial_admin_activation_issued';
            PERFORM pg_temp.expect_redeem(test_case.label,aged.organization_id,aged.flow_id,aged.challenge_digest,
                pg_temp.bound_digest('FA_ACT_HANDLE_V1',aged.organization_id,aged.flow_id),test_case.expected,test_case.delta);
            RAISE EXCEPTION USING ERRCODE='Z0001',MESSAGE='Roll back simulated challenge age';
        EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
        END;
    END LOOP;
END;
$deadline$;
ROLLBACK;

-- The previous suite covered cross-flow attempt accounting and the three-per-hour issue cap.
-- This fixture independently verifies five bad attempts within one flow.
SELECT pg_temp.expect_redeem('bad challenge 1',:b_organization_id,:'b_flow',decode(repeat('ff',32),'hex'),
    pg_temp.bound_digest('FA_ACT_HANDLE_V1',:b_organization_id,:'b_flow'),'DENIED',1);
SELECT pg_temp.expect_redeem('bad challenge 2',:b_organization_id,:'b_flow',decode(repeat('ff',32),'hex'),
    pg_temp.bound_digest('FA_ACT_HANDLE_V1',:b_organization_id,:'b_flow'),'DENIED',1);
SELECT pg_temp.expect_redeem('bad challenge 3',:b_organization_id,:'b_flow',decode(repeat('ff',32),'hex'),
    pg_temp.bound_digest('FA_ACT_HANDLE_V1',:b_organization_id,:'b_flow'),'DENIED',1);
SELECT pg_temp.expect_redeem('bad challenge 4',:b_organization_id,:'b_flow',decode(repeat('ff',32),'hex'),
    pg_temp.bound_digest('FA_ACT_HANDLE_V1',:b_organization_id,:'b_flow'),'DENIED',1);
SELECT pg_temp.expect_redeem('bad challenge 5 closes flow',:b_organization_id,:'b_flow',decode(repeat('ff',32),'hex'),
    pg_temp.bound_digest('FA_ACT_HANDLE_V1',:b_organization_id,:'b_flow'),'DENIED',1);
DO $limit$
DECLARE
    f faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
BEGIN
    SELECT * INTO STRICT f FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id=current_setting('test.a06_b_org')::bigint AND flow_id=current_setting('test.a06_b_flow')::uuid;
    IF (f.state='CANCELLED' AND f.close_reason='ATTEMPT_LIMIT' AND f.closed_at IS NOT NULL
        AND f.version=5 AND f.challenge_attempts=5 AND f.challenge_digest IS NULL AND f.handle_digest IS NULL
        AND f.identity_verified_at IS NULL) IS NOT TRUE
        OR (SELECT count(*) FROM faceaccess.audit_log WHERE organization_id=f.organization_id AND request_id=f.flow_id
            AND action='initial_admin_activation_failed' AND metadata->>'reason'='BAD_CHALLENGE') <> 5
        OR (SELECT count(*) FROM faceaccess.audit_log WHERE organization_id=f.organization_id AND request_id=f.flow_id
            AND action='initial_admin_activation_closed' AND metadata->>'reason'='ATTEMPT_LIMIT') <> 1 THEN
        RAISE EXCEPTION 'A06 challenge attempt exhaustion did not close and audit exactly once';
    END IF;
END;
$limit$;
SELECT pg_temp.expect_redeem('correct challenge denied after attempt exhaustion',:b_organization_id,:'b_flow',
    pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:b_organization_id,:'b_flow'),
    pg_temp.bound_digest('FA_ACT_HANDLE_V1',:b_organization_id,:'b_flow'),'DENIED',0);
SELECT pg_temp.expect_issue('duplicate issue UUID after terminal closure',:b_organization_id,:b_administrator_user_id,:'b_prov',:'b_approval',
    :'b_flow',pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:b_organization_id,:'b_flow'),:'b_evidence',:'b_proofing',:'b_approving','DENIED');

SELECT gen_random_uuid() AS new_b_flow, gen_random_uuid() AS hold_id \gset
SELECT pg_temp.expect_issue('new independent issue after terminal closure',:b_organization_id,:b_administrator_user_id,:'b_prov',:'b_approval',
    :'new_b_flow',pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:b_organization_id,:'new_b_flow'),gen_random_uuid(),:'b_proofing',:'b_approving','CREATED');
-- Establish the actual hold while the new challenge is pending.
SET ROLE faceaccess_activation_approval;
SELECT code AS hold_code FROM faceaccess_api.hold_initial_admin_activation(:b_organization_id,:b_administrator_user_id,
    :'b_prov',:'b_approval',:'hold_id',gen_random_uuid(),:'b_proofing',:'b_approving') \gset
RESET ROLE;
SELECT set_config('test.a06_hold_code',:'hold_code',false),
    set_config('test.a06_new_flow',:'new_b_flow',false) \gset
DO $hold$
BEGIN
    IF current_setting('test.a06_hold_code') <> 'HELD'
       OR NOT EXISTS (SELECT FROM faceaccess_auth_internal.initial_admin_activation_flow
           WHERE organization_id=current_setting('test.a06_b_org')::bigint
             AND flow_id=current_setting('test.a06_new_flow')::uuid
             AND state='CANCELLED' AND close_reason='PLATFORM_HOLD' AND challenge_digest IS NULL) THEN
        RAISE EXCEPTION 'A06 platform hold did not close pending identity challenge';
    END IF;
END;
$hold$;
SELECT pg_temp.expect_redeem('late challenge following platform hold',:b_organization_id,:'new_b_flow',
    pg_temp.bound_digest('FA_ACT_CHALLENGE_V1',:b_organization_id,:'new_b_flow'),
    pg_temp.bound_digest('FA_ACT_HANDLE_V1',:b_organization_id,:'new_b_flow'),'DENIED',0);
SELECT pg_temp.expect_issue('new issue denied after hold',:b_organization_id,:b_administrator_user_id,:'b_prov',:'b_approval',
    gen_random_uuid(),decode(repeat('ab',32),'hex'),gen_random_uuid(),:'b_proofing',:'b_approving','DENIED');

\echo A06 identity challenge, approval, expiry, replay and per-flow limit checks passed.
