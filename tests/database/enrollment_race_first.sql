\set ON_ERROR_STOP on
\ir enrollment_inputs.sql
BEGIN;
SELECT faceaccess_api.enroll_initial_admin_password(:race_org,:race_user,
    '00000000-0000-0000-0000-000000000813','00000000-0000-0000-0000-000000000803',:'synthetic_hash');
-- Hold the real transaction lock so the harness can observe the second login
-- actually waiting for it before the first commits.
SELECT pg_sleep(4);
COMMIT;
