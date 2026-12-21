\set ON_ERROR_STOP on
\ir enrollment_inputs.sql
DO $test$
DECLARE
    ids jsonb := current_setting('test.enrollment_ids')::jsonb;
    legacy_org bigint := (ids->'provisioning-test'->>'org')::bigint;
    legacy_user bigint := (ids->'provisioning-test'->>'user')::bigint;
    rollback_org bigint := (ids->'enroll-rollback'->>'org')::bigint;
    rollback_user bigint := (ids->'enroll-rollback'->>'user')::bigint;
    synthetic_hash text := '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A',22) || '$' || repeat('A',43);
    invalid_hash text;
    attempt record;
BEGIN
    IF current_database() <> 'faceaccess_role_test' OR session_user <> 'fa_rls_authentication'
       OR current_user <> session_user THEN
        RAISE EXCEPTION 'Expected the actual authentication test login';
    END IF;
    FOR attempt IN SELECT * FROM (VALUES
        (legacy_org, legacy_user, '00000000-0000-0000-0000-000000000701'::uuid, NULL::uuid),
        (legacy_org, legacy_user, '00000000-0000-0000-0000-000000000701', '00000000-0000-0000-0000-000000000801'),
        (legacy_org, legacy_user, '00000000-0000-0000-0000-000000000701', '00000000-0000-0000-0000-000000000802'),
        (legacy_org, rollback_user, '00000000-0000-0000-0000-000000000701', '00000000-0000-0000-0000-000000000811'),
        (rollback_org, rollback_user, '00000000-0000-0000-0000-000000000701', '00000000-0000-0000-0000-000000000802'),
        ((ids->'enroll-expired'->>'org')::bigint,(ids->'enroll-expired'->>'user')::bigint,
             '00000000-0000-0000-0000-000000000814','00000000-0000-0000-0000-000000000804'),
        ((ids->'enroll-unapproved'->>'org')::bigint,(ids->'enroll-unapproved'->>'user')::bigint,
             '00000000-0000-0000-0000-000000000815','00000000-0000-0000-0000-000000000805'),
        ((ids->'enroll-existing'->>'org')::bigint,(ids->'enroll-existing'->>'user')::bigint,
             '00000000-0000-0000-0000-000000000816','00000000-0000-0000-0000-000000000806')
    ) AS a(org, usr, provisioning_id, approval_id) LOOP
        BEGIN
            PERFORM faceaccess_api.enroll_initial_admin_password(attempt.org, attempt.usr,
                attempt.provisioning_id, attempt.approval_id, synthetic_hash);
            RAISE EXCEPTION 'Unauthorized, expired, superseded or replacement enrollment was accepted';
        EXCEPTION WHEN insufficient_privilege THEN NULL;
        END;
    END LOOP;
    FOREACH invalid_hash IN ARRAY ARRAY[
        NULL, 'synthetic plaintext', replace(synthetic_hash, 'argon2id', 'argon2i'),
        replace(synthetic_hash, 'm=19456', 'm=8192'), replace(synthetic_hash, 't=2', 't=1'),
        replace(synthetic_hash, 'm=19456', 'm=9999999'), synthetic_hash || ' ',
        left(synthetic_hash, length(synthetic_hash) - 1) || 'B'
    ] LOOP
        BEGIN
            PERFORM faceaccess_api.enroll_initial_admin_password(legacy_org, legacy_user,
                '00000000-0000-0000-0000-000000000701','00000000-0000-0000-0000-000000000811',invalid_hash);
            RAISE EXCEPTION 'Invalid Argon2id envelope was accepted';
        EXCEPTION WHEN invalid_parameter_value THEN NULL;
        END;
    END LOOP;
    -- Failure after the credential INSERT must roll back the credential too.
    PERFORM set_config('test.force_enrollment_failure', 'on', true);
    BEGIN
        PERFORM faceaccess_api.enroll_initial_admin_password(rollback_org,rollback_user,
            '00000000-0000-0000-0000-000000000812','00000000-0000-0000-0000-000000000802',synthetic_hash);
        RAISE EXCEPTION 'Expected a synthetic final audit failure';
    EXCEPTION WHEN SQLSTATE 'P8008' THEN NULL;
    END;
END;
$test$;

BEGIN ISOLATION LEVEL REPEATABLE READ;
DO $test$
DECLARE
    ids jsonb := current_setting('test.enrollment_ids')::jsonb;
BEGIN
    BEGIN
        PERFORM faceaccess_api.enroll_initial_admin_password(
            (ids->'provisioning-test'->>'org')::bigint,(ids->'provisioning-test'->>'user')::bigint,
            '00000000-0000-0000-0000-000000000701','00000000-0000-0000-0000-000000000811',NULL);
        RAISE EXCEPTION 'Stale snapshot isolation was accepted';
    EXCEPTION WHEN invalid_parameter_value THEN NULL;
    END;
END;
$test$;
ROLLBACK;

DO $test$
DECLARE
    ids jsonb := current_setting('test.enrollment_ids')::jsonb;
BEGIN
    PERFORM set_config('app.organization_id', '1', true);
    PERFORM set_config('app.tenant_context_stamp', pg_current_xact_id()::text || ':1', true);
    BEGIN
        PERFORM faceaccess_api.enroll_initial_admin_password(
            (ids->'provisioning-test'->>'org')::bigint,(ids->'provisioning-test'->>'user')::bigint,
            '00000000-0000-0000-0000-000000000701','00000000-0000-0000-0000-000000000811',NULL);
        RAISE EXCEPTION 'Existing tenant context was accepted';
    EXCEPTION WHEN invalid_parameter_value THEN NULL;
    END;
END;
$test$;

SELECT faceaccess_api.enroll_initial_admin_password(:legacy_org,:legacy_user,
    '00000000-0000-0000-0000-000000000701','00000000-0000-0000-0000-000000000811',:'synthetic_hash');
-- Successful retry proves the earlier late failure did not consume approval or
-- leave a credential behind. Explicit rollback also leaves both unchanged.
BEGIN;
SELECT faceaccess_api.enroll_initial_admin_password(:rollback_org,:rollback_user,
    '00000000-0000-0000-0000-000000000812','00000000-0000-0000-0000-000000000802',:'synthetic_hash');
ROLLBACK;
SELECT faceaccess_api.enroll_initial_admin_password(:rollback_org,:rollback_user,
    '00000000-0000-0000-0000-000000000812','00000000-0000-0000-0000-000000000802',:'synthetic_hash');

DO $test$
DECLARE
    ids jsonb := current_setting('test.enrollment_ids')::jsonb;
BEGIN
    BEGIN
        PERFORM faceaccess_api.enroll_initial_admin_password(
            (ids->'provisioning-test'->>'org')::bigint,(ids->'provisioning-test'->>'user')::bigint,
            '00000000-0000-0000-0000-000000000701','00000000-0000-0000-0000-000000000811',
            '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('B',21) || 'A$' || repeat('B',42) || 'A');
        RAISE EXCEPTION 'A consumed enrollment approval permitted replacement';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
END;
$test$;
\echo Authentication enrollment, invalid hashes, replay, rollback and tenant checks passed.
