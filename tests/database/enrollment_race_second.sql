\set ON_ERROR_STOP on
\ir enrollment_inputs.sql
DO $test$
DECLARE
    ids jsonb := current_setting('test.enrollment_ids')::jsonb;
BEGIN
    BEGIN
        PERFORM faceaccess_api.enroll_initial_admin_password(
            (ids->'enroll-race'->>'org')::bigint,(ids->'enroll-race'->>'user')::bigint,
            '00000000-0000-0000-0000-000000000813','00000000-0000-0000-0000-000000000803',
            '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('B',21) || 'A$' || repeat('B',42) || 'A');
        RAISE EXCEPTION 'Concurrent replacement enrollment was accepted';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
END;
$test$;
\echo Concurrent second request rejected after the first committed.
