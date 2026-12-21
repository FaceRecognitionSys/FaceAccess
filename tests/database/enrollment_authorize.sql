\set ON_ERROR_STOP on
\ir enrollment_inputs.sql

DO $test$
DECLARE
    ids jsonb := current_setting('test.enrollment_ids')::jsonb;
    legacy_org bigint := (ids->'provisioning-test'->>'org')::bigint;
    legacy_user bigint := (ids->'provisioning-test'->>'user')::bigint;
    other_user bigint := (ids->'enroll-rollback'->>'user')::bigint;
BEGIN
    BEGIN
        PERFORM faceaccess_api.authorize_initial_admin_enrollment(legacy_org, other_user,
            '00000000-0000-0000-0000-000000000701','00000000-0000-0000-0000-000000000899');
        RAISE EXCEPTION 'Approval accepted a cross-tenant subject';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        PERFORM faceaccess_api.authorize_initial_admin_enrollment(legacy_org, legacy_user,
            '00000000-0000-0000-0000-000000000812','00000000-0000-0000-0000-000000000899');
        RAISE EXCEPTION 'Approval accepted an unrelated provisioning request';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
END;
$test$;

SELECT faceaccess_api.authorize_initial_admin_enrollment(:legacy_org,:legacy_user,'00000000-0000-0000-0000-000000000701','00000000-0000-0000-0000-000000000801');
-- Reissue supersedes the preceding approval.
SELECT faceaccess_api.authorize_initial_admin_enrollment(:legacy_org,:legacy_user,'00000000-0000-0000-0000-000000000701','00000000-0000-0000-0000-000000000811');
SELECT faceaccess_api.authorize_initial_admin_enrollment(:rollback_org,:rollback_user,'00000000-0000-0000-0000-000000000812','00000000-0000-0000-0000-000000000802');
SELECT faceaccess_api.authorize_initial_admin_enrollment(:race_org,:race_user,'00000000-0000-0000-0000-000000000813','00000000-0000-0000-0000-000000000803');
SELECT faceaccess_api.authorize_initial_admin_enrollment(:expired_org,:expired_user,'00000000-0000-0000-0000-000000000814','00000000-0000-0000-0000-000000000804');
SELECT faceaccess_api.authorize_initial_admin_enrollment(:existing_org,:existing_user,'00000000-0000-0000-0000-000000000816','00000000-0000-0000-0000-000000000806');

DO $test$
DECLARE
    ids jsonb := current_setting('test.enrollment_ids')::jsonb;
BEGIN
    BEGIN
        PERFORM faceaccess_api.authorize_initial_admin_enrollment(
            (ids->'enroll-rollback'->>'org')::bigint, (ids->'enroll-rollback'->>'user')::bigint,
            '00000000-0000-0000-0000-000000000812','00000000-0000-0000-0000-000000000811');
        RAISE EXCEPTION 'Approval UUID was reused across tenants';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
END;
$test$;
