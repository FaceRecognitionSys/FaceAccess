\set ON_ERROR_STOP on
\ir enrollment_inputs.sql
DO $test$
DECLARE
    ids jsonb := current_setting('test.enrollment_ids')::jsonb;
BEGIN
    BEGIN
        PERFORM faceaccess_api.authorize_initial_admin_enrollment(
            (ids->'provisioning-test'->>'org')::bigint,(ids->'provisioning-test'->>'user')::bigint,
            '00000000-0000-0000-0000-000000000701','00000000-0000-0000-0000-000000000899');
        RAISE EXCEPTION 'Completed initial enrollment allowed a new approval';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
END;
$test$;
