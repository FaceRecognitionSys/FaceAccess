\set ON_ERROR_STOP on
\ir enrollment_inputs.sql
DO $test$
DECLARE
    ids jsonb := current_setting('test.enrollment_ids')::jsonb;
    org bigint := (ids->'provisioning-test'->>'org')::bigint;
    usr bigint := (ids->'provisioning-test'->>'user')::bigint;
    denied_sql text;
BEGIN
    IF current_database() <> 'faceaccess_role_test' OR current_user <> session_user
       OR EXISTS (SELECT FROM pg_roles WHERE rolname = session_user AND (rolsuper OR rolbypassrls)) THEN
        RAISE EXCEPTION 'Expected an actual restricted service login';
    END IF;
    IF session_user <> 'fa_rls_provisioning' THEN
        BEGIN
            PERFORM faceaccess_api.authorize_initial_admin_enrollment(org, usr,
                '00000000-0000-0000-0000-000000000701','00000000-0000-0000-0000-000000000811');
            RAISE EXCEPTION 'Unauthorized caller obtained enrollment approval';
        EXCEPTION WHEN insufficient_privilege THEN NULL;
        END;
    END IF;
    IF session_user <> 'fa_rls_authentication' THEN
        BEGIN
            PERFORM faceaccess_api.enroll_initial_admin_password(org,usr,
                '00000000-0000-0000-0000-000000000701','00000000-0000-0000-0000-000000000811',
                '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A',22) || '$' || repeat('A',43));
            RAISE EXCEPTION 'Unauthorized caller performed enrollment';
        EXCEPTION WHEN insufficient_privilege THEN NULL;
        END;
    END IF;
    FOREACH denied_sql IN ARRAY ARRAY[
        'SET ROLE faceaccess_enrollment_approval_owner',
        'SET ROLE faceaccess_enrollment_owner',
        'SELECT secret_hash FROM faceaccess.user_credential',
        'UPDATE faceaccess.app_user SET is_active = true',
        'SELECT faceaccess.prepare_initial_admin_enrollment(1,1,NULL)',
        'INSERT INTO faceaccess.audit_log (organization_id, actor_type, action, target_type, outcome) VALUES (1,''SYSTEM'',''initial_admin_enrollment_authorized'',''app_user'',''SUCCESS'')'
    ] LOOP
        BEGIN
            EXECUTE denied_sql;
            RAISE EXCEPTION 'Unexpected service privilege';
        EXCEPTION WHEN insufficient_privilege THEN NULL;
        END;
    END LOOP;
END;
$test$;
