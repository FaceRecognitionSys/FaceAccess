\set ON_ERROR_STOP on
DO $guard$
BEGIN
    IF current_database() <> 'faceaccess_role_test'
       OR current_setting('server_version_num') <> '170012'
       OR current_setting('data_directory') NOT LIKE '%faceaccess-pg-test-%' THEN
        RAISE EXCEPTION 'A05 requires the disposable PostgreSQL 17.12 harness';
    END IF;
END;
$guard$;

-- Create genuine post-0009 onboarding receipts through the existing service API.
SELECT gen_random_uuid() AS prov, gen_random_uuid() AS approval \gset
SET ROLE faceaccess_provisioning;
SELECT * FROM faceaccess_api.provision_organization(
    'Binding fixture', 'a05-binding-fixture', 'Synthetic', 'Test', 'Admin', 'admin', :'prov') \gset
SELECT faceaccess_api.authorize_initial_admin_enrollment(
    :organization_id, :administrator_user_id, :'prov', :'approval');
RESET ROLE;
SET ROLE faceaccess_authentication;
-- Reuse the enrollment fixture's deliberately synthetic canonical PHC shape.
SELECT faceaccess_api.enroll_initial_admin_password(
    :organization_id, :administrator_user_id, :'prov', :'approval',
    '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A',22) || '$' || repeat('A',43));
RESET ROLE;

BEGIN;
SELECT set_config('test.a05_org', :'organization_id', true),
       set_config('test.a05_user', :'administrator_user_id', true),
       set_config('test.a05_prov', :'prov', true),
       set_config('test.a05_approval', :'approval', true) \gset

CREATE FUNCTION pg_temp.issue_for_fixture(p_org bigint, p_user bigint, p_prov uuid, p_approval uuid,
    p_legacy uuid DEFAULT NULL, p_profile text DEFAULT NULL)
RETURNS text LANGUAGE plpgsql AS $test$
DECLARE
    actual_code text;
BEGIN
    SET LOCAL ROLE faceaccess_activation_approval;
    SELECT code INTO STRICT actual_code FROM faceaccess_api.issue_initial_admin_activation(
        p_org, gen_random_uuid(), p_user, p_prov, p_approval,
        decode(repeat('aa',32),'hex'), gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), p_legacy, p_profile);
    RESET ROLE;
    RETURN actual_code;
END;
$test$;

CREATE FUNCTION pg_temp.expect_binding_denial(p_label text, p_mutation text,
    p_org bigint, p_user bigint, p_prov uuid, p_approval uuid,
    p_legacy uuid DEFAULT NULL, p_profile text DEFAULT NULL)
RETURNS void LANGUAGE plpgsql AS $test$
DECLARE
    actual_code text;
BEGIN
    -- Every case begins with the same valid receipt and undisturbed credential.
    -- The superuser mutation simulates an inconsistent stored record only in this fixture.
    BEGIN
        IF p_mutation IS NOT NULL THEN EXECUTE p_mutation; END IF;
        actual_code := pg_temp.issue_for_fixture(p_org,p_user,p_prov,p_approval,p_legacy,p_profile);
        IF actual_code IS DISTINCT FROM 'DENIED'
           OR EXISTS (SELECT FROM faceaccess_auth_internal.initial_admin_activation_flow
                      WHERE organization_id = p_org)
           OR EXISTS (SELECT FROM faceaccess.audit_log
                      WHERE organization_id = p_org AND action = 'initial_admin_activation_issued') THEN
            RAISE EXCEPTION 'A05 acceptance failure: % (outcome %)', p_label, actual_code;
        END IF;
        RAISE EXCEPTION USING ERRCODE = 'Z0001', MESSAGE = 'Roll back isolated A05 mutation';
    EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
    END;
    RAISE NOTICE 'A05 passed: %',p_label;
END;
$test$;

DO $cases$
DECLARE
    org bigint := current_setting('test.a05_org')::bigint;
    usr bigint := current_setting('test.a05_user')::bigint;
    prov uuid := current_setting('test.a05_prov')::uuid;
    approval uuid := current_setting('test.a05_approval')::uuid;
    password_id bigint;
    role_id_bound bigint;
    receipt_id bigint;
    approval_id bigint;
    provisioning_id bigint;
    case_row record;
    actual_code text;
BEGIN
    SELECT credential_id INTO STRICT password_id FROM faceaccess.user_credential
    WHERE organization_id = org AND user_id = usr AND credential_type = 'PASSWORD';
    SELECT role_id INTO STRICT role_id_bound FROM faceaccess.app_user WHERE organization_id = org AND user_id = usr;
    SELECT audit_log_id INTO STRICT receipt_id FROM faceaccess.audit_log
    WHERE organization_id = org AND action = 'initial_admin_password_enrolled';
    SELECT audit_log_id INTO STRICT approval_id FROM faceaccess.audit_log
    WHERE organization_id = org AND action = 'initial_admin_enrollment_authorized';
    SELECT audit_log_id INTO STRICT provisioning_id FROM faceaccess.audit_log
    WHERE organization_id = org AND action = 'organization_provisioned';

    -- A successful control rules out unrelated eligibility failures masking a negative result.
    BEGIN
        actual_code := pg_temp.issue_for_fixture(org,usr,prov,approval);
        IF actual_code IS DISTINCT FROM 'CREATED' THEN
            RAISE EXCEPTION 'A05 fixture control did not issue activation';
        END IF;
        RAISE EXCEPTION USING ERRCODE = 'Z0001', MESSAGE = 'Roll back A05 control';
    EXCEPTION WHEN SQLSTATE 'Z0001' THEN NULL;
    END;

    PERFORM pg_temp.expect_binding_denial('unknown original provisioning request', NULL, org,usr,gen_random_uuid(),approval);
    PERFORM pg_temp.expect_binding_denial('unknown original enrollment approval', NULL, org,usr,prov,gen_random_uuid());
    FOR case_row IN SELECT * FROM (VALUES
        ('missing provisioning receipt', format('DELETE FROM faceaccess.audit_log WHERE organization_id=%s AND audit_log_id=%s',org,provisioning_id)),
        ('missing enrollment receipt', format('DELETE FROM faceaccess.audit_log WHERE organization_id=%s AND audit_log_id=%s',org,receipt_id)),
        ('missing approval receipt', format('DELETE FROM faceaccess.audit_log WHERE organization_id=%s AND audit_log_id=%s',org,approval_id)),
        ('wrong provisioning action', format('UPDATE faceaccess.audit_log SET action=''fixture'' WHERE organization_id=%s AND audit_log_id=%s',org,provisioning_id)),
        ('wrong enrollment action', format('UPDATE faceaccess.audit_log SET action=''fixture'' WHERE organization_id=%s AND audit_log_id=%s',org,receipt_id)),
        ('wrong approval action', format('UPDATE faceaccess.audit_log SET action=''fixture'' WHERE organization_id=%s AND audit_log_id=%s',org,approval_id)),
        ('wrong receipt actor type', format('UPDATE faceaccess.audit_log SET actor_type=''USER'' WHERE organization_id=%s AND audit_log_id=%s',org,receipt_id)),
        ('failed approval receipt', format('UPDATE faceaccess.audit_log SET outcome=''DENIED'' WHERE organization_id=%s AND audit_log_id=%s',org,approval_id)),
        ('wrong provisioning target type', format('UPDATE faceaccess.audit_log SET target_type=''app_user'' WHERE organization_id=%s AND audit_log_id=%s',org,provisioning_id)),
        ('wrong enrollment target', format('UPDATE faceaccess.audit_log SET target_id=target_id+100000 WHERE organization_id=%s AND audit_log_id=%s',org,receipt_id)),
        ('wrong approval target', format('UPDATE faceaccess.audit_log SET target_id=target_id+100000 WHERE organization_id=%s AND audit_log_id=%s',org,approval_id)),
        ('wrong approval UUID', format('UPDATE faceaccess.audit_log SET request_id=gen_random_uuid() WHERE organization_id=%s AND audit_log_id=%s',org,approval_id)),
        ('enrollment references different provisioning UUID', format('UPDATE faceaccess.audit_log SET metadata=jsonb_set(metadata,''{provisioning_request_id}'',to_jsonb(gen_random_uuid())) WHERE organization_id=%s AND audit_log_id=%s',org,receipt_id)),
        ('approval references different provisioning UUID', format('UPDATE faceaccess.audit_log SET metadata=jsonb_set(metadata,''{provisioning_request_id}'',to_jsonb(gen_random_uuid())) WHERE organization_id=%s AND audit_log_id=%s',org,approval_id)),
        ('approval issued after enrollment', format('UPDATE faceaccess.audit_log SET occurred_at=clock_timestamp()+interval ''1 hour'' WHERE organization_id=%s AND audit_log_id=%s',org,approval_id)),
        ('enrollment outside approval deadline', format('UPDATE faceaccess.audit_log SET occurred_at=occurred_at+interval ''1 hour'' WHERE organization_id=%s AND audit_log_id=%s',org,receipt_id)),
        ('provisioning metadata wrong administrator', format('UPDATE faceaccess.audit_log SET metadata=jsonb_set(metadata,''{administrator_user_id}'',to_jsonb(%s::bigint)) WHERE organization_id=%s AND audit_log_id=%s',usr+100000,org,provisioning_id)),
        ('provisioning metadata string administrator ID', format('UPDATE faceaccess.audit_log SET metadata=jsonb_set(metadata,''{administrator_user_id}'',to_jsonb(%L::text)) WHERE organization_id=%s AND audit_log_id=%s',usr,org,provisioning_id)),
        ('missing password ID with profile present', format('UPDATE faceaccess.audit_log SET metadata=metadata-''password_credential_id'' WHERE organization_id=%s AND audit_log_id=%s',org,receipt_id)),
        ('missing profile with password ID present', format('UPDATE faceaccess.audit_log SET metadata=metadata-''password_input_profile'' WHERE organization_id=%s AND audit_log_id=%s',org,receipt_id)),
        ('null credential ID', format('UPDATE faceaccess.audit_log SET metadata=jsonb_set(metadata,''{password_credential_id}'',''null'') WHERE organization_id=%s AND audit_log_id=%s',org,receipt_id)),
        ('credential ID stored as string', format('UPDATE faceaccess.audit_log SET metadata=jsonb_set(metadata,''{password_credential_id}'',to_jsonb(%L::text)) WHERE organization_id=%s AND audit_log_id=%s',password_id,org,receipt_id)),
        ('receipt references wrong password ID', format('UPDATE faceaccess.audit_log SET metadata=jsonb_set(metadata,''{password_credential_id}'',to_jsonb(%s::bigint)) WHERE organization_id=%s AND audit_log_id=%s',password_id+100000,org,receipt_id)),
        ('unknown password input profile', format('UPDATE faceaccess.audit_log SET metadata=jsonb_set(metadata,''{password_input_profile}'',''"UNKNOWN"'') WHERE organization_id=%s AND audit_log_id=%s',org,receipt_id)),
        ('profile stored as array', format('UPDATE faceaccess.audit_log SET metadata=jsonb_set(metadata,''{password_input_profile}'',''["UTF8_NFC_V1"]'') WHERE organization_id=%s AND audit_log_id=%s',org,receipt_id)),
        ('null password input profile', format('UPDATE faceaccess.audit_log SET metadata=jsonb_set(metadata,''{password_input_profile}'',''null'') WHERE organization_id=%s AND audit_log_id=%s',org,receipt_id)),
        ('receipt profile changed to legacy exact', format('UPDATE faceaccess.audit_log SET metadata=jsonb_set(metadata,''{password_input_profile}'',''"UTF8_EXACT_V1"'') WHERE organization_id=%s AND audit_log_id=%s',org,receipt_id)),
        ('missing password row', format('DELETE FROM faceaccess.user_credential WHERE organization_id=%s AND credential_id=%s',org,password_id)),
        ('revoked original password', format('UPDATE faceaccess.user_credential SET revoked_at=clock_timestamp() WHERE organization_id=%s AND credential_id=%s',org,password_id)),
        ('expired original password', format('UPDATE faceaccess.user_credential SET expires_at=created_at+interval ''1 microsecond'' WHERE organization_id=%s AND credential_id=%s',org,password_id)),
        ('additional historical password', format('INSERT INTO faceaccess.user_credential(organization_id,user_id,credential_type,secret_hash,revoked_at) VALUES(%s,%s,''PASSWORD'',''synthetic'',CURRENT_TIMESTAMP)',org,usr)),
        ('replacement password after original removal', format('DELETE FROM faceaccess.user_credential WHERE organization_id=%s AND credential_id=%s; INSERT INTO faceaccess.user_credential(organization_id,user_id,credential_type,secret_hash) VALUES(%s,%s,''PASSWORD'',''synthetic'')',org,password_id,org,usr)),
        ('existing recovery code', format('INSERT INTO faceaccess.user_credential(organization_id,user_id,credential_type,secret_hash) VALUES(%s,%s,''RECOVERY_CODE'',''synthetic'')',org,usr)),
        ('current session', format('INSERT INTO faceaccess.auth_session(organization_id,user_id,expires_at,last_seen_at,idle_expires_at,authentication_method) VALUES(%s,%s,now()+interval ''1 hour'',now(),now()+interval ''30 minutes'',''PASSWORD'')',org,usr)),
        ('historical revoked session', format('INSERT INTO faceaccess.auth_session(organization_id,user_id,created_at,expires_at,last_seen_at,idle_expires_at,authentication_method,revoked_at) VALUES(%s,%s,now()-interval ''2 hours'',now()-interval ''1 hour'',now()-interval ''2 hours'',now()-interval ''1 hour'',''PASSWORD'',now()-interval ''1 hour'')',org,usr)),
        ('renamed original administrator role', format('UPDATE faceaccess.role SET name=''Other'' WHERE organization_id=%s AND role_id=%s',org,role_id_bound)),
        ('unprotected administrator role', format('UPDATE faceaccess.role SET is_system_role=false WHERE organization_id=%s AND role_id=%s',org,role_id_bound)),
        ('changed original user role', format('UPDATE faceaccess.app_user SET role_id=(SELECT min(role_id) FROM faceaccess.role WHERE organization_id=%s AND role_id<>%s) WHERE organization_id=%s AND user_id=%s',org,role_id_bound,org,usr)),
        ('missing original capability', format('DELETE FROM faceaccess.role_capability WHERE organization_id=%s AND role_id=%s AND capability_code=''manage_users''',org,role_id_bound)),
        ('unexpected additional capability', format('INSERT INTO faceaccess.role_capability(organization_id,role_id,capability_code) VALUES(%s,%s,''synthetic_extra'')',org,role_id_bound)),
        ('additional undeleted user', format('INSERT INTO faceaccess.app_user(organization_id,role_id,first_name,last_name,username,updated_at) VALUES(%s,%s,''Synthetic'',''Peer'',''peer'',now())',org,role_id_bound)),
        ('already active original user', format('UPDATE faceaccess.app_user SET is_active=true WHERE organization_id=%s AND user_id=%s',org,usr)),
        ('deleted original user', format('UPDATE faceaccess.app_user SET deleted_at=now() WHERE organization_id=%s AND user_id=%s',org,usr)),
        ('inactive organization', format('UPDATE faceaccess.organization SET is_active=false WHERE organization_id=%s',org)),
        ('deleted organization', format('UPDATE faceaccess.organization SET is_active=false,deleted_at=now() WHERE organization_id=%s',org)),
        ('changed original identity timestamp', format('UPDATE faceaccess.app_user SET created_at=created_at+interval ''1 second'' WHERE organization_id=%s AND user_id=%s',org,usr)),
        ('unrevoked verified MFA factor', format('INSERT INTO faceaccess.user_credential(organization_id,user_id,credential_type,mfa_factor_id,mfa_secret_encrypted,mfa_key_ref,mfa_enrolled_at,mfa_last_counter,last_used_at) VALUES(%s,%s,''TOTP'',gen_random_uuid(),decode(''010100000001''||repeat(''00'',49),''hex''),''synthetic'',now(),42,now())',org,usr)),
        ('historical revoked verified MFA factor', format('INSERT INTO faceaccess.user_credential(organization_id,user_id,credential_type,mfa_factor_id,mfa_secret_encrypted,mfa_key_ref,mfa_enrolled_at,mfa_last_counter,last_used_at,revoked_at) VALUES(%s,%s,''TOTP'',gen_random_uuid(),decode(''010100000001''||repeat(''00'',49),''hex''),''synthetic'',now(),42,now(),now())',org,usr)),
        ('prior activation evidence with inactive original user', format(
            'INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,request_id,metadata)
             VALUES(%s,''SYSTEM'',''initial_admin_activated'',''app_user'',%s,''SUCCESS'',gen_random_uuid(),
                jsonb_build_object(''database_principal'',session_user,''version'',1,''claim_id'',gen_random_uuid(),
                    ''password_credential_id'',%s,''factor_credential_id'',%s,''mfa_factor_id'',gen_random_uuid(),
                    ''accepted_counter'',42,''provisioning_audit_id'',%s,''password_enrollment_audit_id'',%s))',
            org,usr,password_id,password_id+100000,provisioning_id,receipt_id))
    ) AS cases(label, mutation) LOOP
        PERFORM pg_temp.expect_binding_denial(case_row.label,case_row.mutation,org,usr,prov,approval);
    END LOOP;

    -- Legacy input cannot override any partial or complete explicit receipt binding.
    PERFORM pg_temp.expect_binding_denial('legacy override of explicit receipt',NULL,
        org,usr,prov,approval,gen_random_uuid(),'UTF8_EXACT_V1');
    PERFORM pg_temp.expect_binding_denial('legacy override of incomplete receipt',
        format('UPDATE faceaccess.audit_log SET metadata=metadata-''password_input_profile'' WHERE organization_id=%s AND audit_log_id=%s',org,receipt_id),
        org,usr,prov,approval,gen_random_uuid(),'UTF8_EXACT_V1');
    PERFORM pg_temp.expect_binding_denial('unrecognized legacy profile',
        format('UPDATE faceaccess.audit_log SET metadata=metadata-''password_input_profile''-''password_credential_id'' WHERE organization_id=%s AND audit_log_id=%s',org,receipt_id),
        org,usr,prov,approval,gen_random_uuid(),'UNKNOWN');
END;
$cases$;
ROLLBACK;

-- Check that the versioned 0009 replacement of the original enrollment API
-- preserves its former security behavior and rolls back its new binding receipt.
SELECT gen_random_uuid() AS prov_retry, gen_random_uuid() AS approval_retry \gset
SET ROLE faceaccess_provisioning;
SELECT * FROM faceaccess_api.provision_organization(
    'Binding rollback fixture', 'a05-binding-rollback', 'Synthetic', 'Test', 'Admin', 'admin', :'prov_retry') \gset retry_
SELECT faceaccess_api.authorize_initial_admin_enrollment(
    :retry_organization_id, :retry_administrator_user_id, :'prov_retry', :'approval_retry');
RESET ROLE;

BEGIN;
SELECT set_config('test.a05_retry_org', :'retry_organization_id', true),
       set_config('test.a05_retry_user', :'retry_administrator_user_id', true),
       set_config('test.a05_retry_prov', :'prov_retry', true),
       set_config('test.a05_retry_approval', :'approval_retry', true) \gset

CREATE FUNCTION pg_temp.reject_binding_audit()
RETURNS trigger LANGUAGE plpgsql AS $test$
BEGIN
    RAISE EXCEPTION 'Synthetic enrollment audit failure' USING ERRCODE = 'P8008';
END;
$test$;
CREATE TRIGGER test_reject_binding_audit BEFORE INSERT ON faceaccess.audit_log
    FOR EACH ROW WHEN (NEW.action = 'initial_admin_password_enrolled')
    EXECUTE FUNCTION pg_temp.reject_binding_audit();

DO $enrollment$
DECLARE
    org bigint := current_setting('test.a05_retry_org')::bigint;
    usr bigint := current_setting('test.a05_retry_user')::bigint;
    prov uuid := current_setting('test.a05_retry_prov')::uuid;
    approval uuid := current_setting('test.a05_retry_approval')::uuid;
    synthetic_hash text := '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A',22) || '$' || repeat('A',43);
    invalid_hash text;
    routine regprocedure := 'faceaccess_api.enroll_initial_admin_password(bigint,bigint,uuid,uuid,text)'::regprocedure;
BEGIN
    IF NOT has_function_privilege('faceaccess_authentication',routine,'EXECUTE')
        OR has_function_privilege('faceaccess_provisioning',routine,'EXECUTE')
        OR EXISTS (SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) acl
                   WHERE p.oid=routine AND acl.grantee=0)
        OR NOT EXISTS (SELECT FROM pg_proc WHERE oid=routine AND prosecdef
            AND proowner='faceaccess_enrollment_owner'::regrole AND prorettype='void'::regtype) THEN
        RAISE EXCEPTION 'A05 enrollment replacement changed its API or caller boundary';
    END IF;
    SET LOCAL ROLE faceaccess_authentication;
    FOREACH invalid_hash IN ARRAY ARRAY[
        NULL, 'synthetic plaintext', replace(synthetic_hash,'argon2id','argon2i'),
        replace(synthetic_hash,'m=19456','m=8192'), replace(synthetic_hash,'t=2','t=1'),
        replace(synthetic_hash,'m=19456','m=9999999'), replace(synthetic_hash,'p=1','p=9'),
        synthetic_hash || ' ', left(synthetic_hash,length(synthetic_hash)-1) || 'B'
    ] LOOP
        BEGIN
            PERFORM faceaccess_api.enroll_initial_admin_password(org,usr,prov,approval,invalid_hash);
            RAISE EXCEPTION 'A05 replacement accepted an invalid password envelope';
        EXCEPTION WHEN invalid_parameter_value THEN NULL;
        END;
    END LOOP;
    BEGIN
        PERFORM faceaccess_api.enroll_initial_admin_password(org,usr,prov,approval,synthetic_hash);
        RAISE EXCEPTION 'A05 replacement did not fail its synthetic audit insertion';
    EXCEPTION WHEN SQLSTATE 'P8008' THEN NULL;
    END;
    RESET ROLE;
    IF EXISTS (SELECT FROM faceaccess.user_credential WHERE organization_id=org)
       OR EXISTS (SELECT FROM faceaccess.audit_log WHERE organization_id=org AND action='initial_admin_password_enrolled') THEN
        RAISE EXCEPTION 'A05 replacement retained a credential or success receipt after rollback';
    END IF;
END;
$enrollment$;
ROLLBACK;

-- Retry after rollback, then check one-use behavior in a separate transaction.
SET ROLE faceaccess_authentication;
SELECT faceaccess_api.enroll_initial_admin_password(
    :retry_organization_id,:retry_administrator_user_id,:'prov_retry',:'approval_retry',
    '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A',22) || '$' || repeat('A',43));
RESET ROLE;
BEGIN;
SELECT set_config('test.a05_retry_org', :'retry_organization_id', true),
       set_config('test.a05_retry_user', :'retry_administrator_user_id', true),
       set_config('test.a05_retry_prov', :'prov_retry', true),
       set_config('test.a05_retry_approval', :'approval_retry', true) \gset
DO $replay$
DECLARE
    org bigint := current_setting('test.a05_retry_org')::bigint;
    usr bigint := current_setting('test.a05_retry_user')::bigint;
BEGIN
    SET LOCAL ROLE faceaccess_authentication;
    BEGIN
        PERFORM faceaccess_api.enroll_initial_admin_password(org,usr,
            current_setting('test.a05_retry_prov')::uuid,current_setting('test.a05_retry_approval')::uuid,
            '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A',22) || '$' || repeat('A',43));
        RAISE EXCEPTION 'A05 replacement permitted enrollment replay';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    RESET ROLE;
    IF (SELECT count(*) FROM faceaccess.user_credential WHERE organization_id=org) <> 1
       OR (SELECT count(*) FROM faceaccess.audit_log a JOIN faceaccess.user_credential c USING (organization_id)
           WHERE a.organization_id=org AND a.action='initial_admin_password_enrolled'
             AND a.metadata->'password_credential_id'=to_jsonb(c.credential_id)
             AND a.metadata->>'password_input_profile'='UTF8_NFC_V1') <> 1 THEN
        RAISE EXCEPTION 'A05 replacement retry or exact receipt binding failed';
    END IF;
END;
$replay$;
ROLLBACK;
\echo A05 replacement enrollment signature, PHC bounds, audit rollback and replay checks passed.
\echo A05 original receipt, credential and administrator eligibility checks passed.
