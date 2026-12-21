-- Synthetic identifiers are supplied by the verified disposable database.
DO $guard$
BEGIN
    IF current_database() <> 'faceaccess_role_test' THEN
        RAISE EXCEPTION 'Enrollment fixture requires the disposable database';
    END IF;
END;
$guard$;
SELECT set_config('test.enrollment_ids', :'enrollment_ids', false) AS fixture_ids \gset
SELECT
    :'enrollment_ids'::jsonb->'provisioning-test'->>'org' AS legacy_org,
    :'enrollment_ids'::jsonb->'provisioning-test'->>'user' AS legacy_user,
    :'enrollment_ids'::jsonb->'enroll-rollback'->>'org' AS rollback_org,
    :'enrollment_ids'::jsonb->'enroll-rollback'->>'user' AS rollback_user,
    :'enrollment_ids'::jsonb->'enroll-race'->>'org' AS race_org,
    :'enrollment_ids'::jsonb->'enroll-race'->>'user' AS race_user,
    :'enrollment_ids'::jsonb->'enroll-expired'->>'org' AS expired_org,
    :'enrollment_ids'::jsonb->'enroll-expired'->>'user' AS expired_user,
    :'enrollment_ids'::jsonb->'enroll-existing'->>'org' AS existing_org,
    :'enrollment_ids'::jsonb->'enroll-existing'->>'user' AS existing_user
\gset
-- Deliberately synthetic PHC-shaped data, unrelated to any actual password.
SELECT '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A',22) || '$' || repeat('A',43) AS synthetic_hash \gset
