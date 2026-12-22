\set ON_ERROR_STOP on
DO $test$
DECLARE
    principal text;
    routine record;
    total integer := 0;
BEGIN
    IF current_database() <> 'faceaccess_role_test' OR current_setting('server_version_num') <> '170012' THEN
        RAISE EXCEPTION 'Activation catalog checks require the disposable PostgreSQL 17.12 cluster';
    END IF;
    IF (SELECT count(*) FROM pg_class WHERE relnamespace = 'faceaccess'::regnamespace AND relkind = 'r'
            AND relname <> 'schema_migrations' AND relrowsecurity AND relforcerowsecurity) <> 23
        OR (SELECT count(*) FROM pg_class WHERE relnamespace = 'faceaccess_auth_internal'::regnamespace
            AND relkind = 'r' AND relrowsecurity AND relforcerowsecurity) <> 1
        OR (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'faceaccess_auth_internal'
            AND table_name = 'initial_admin_activation_flow') <> 31 THEN
        RAISE EXCEPTION 'Unexpected application or private flow schema';
    END IF;
    IF EXISTS (
        SELECT FROM pg_roles r
        WHERE rolname LIKE 'faceaccess_activation_%_owner'
          AND (rolcanlogin OR rolinherit OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls
            OR has_schema_privilege(r.oid, 'faceaccess_api', 'CREATE')
            OR has_schema_privilege(r.oid, 'faceaccess_auth_internal', 'CREATE'))
    ) THEN RAISE EXCEPTION 'Unexpected privileges for an activation definer'; END IF;

    FOR routine IN SELECT p.oid, proname, prosecdef, proacl, rolname
        FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
        WHERE pronamespace = 'faceaccess_api'::regnamespace AND r.rolname LIKE 'faceaccess_activation_%_owner'
    LOOP
        total := total + 1;
        IF NOT routine.prosecdef OR EXISTS (SELECT FROM aclexplode(routine.proacl) WHERE grantee = 0) THEN
            RAISE EXCEPTION 'Activation routine lacks a private definer';
        END IF;
        FOR principal IN SELECT rolname FROM pg_roles WHERE rolname LIKE 'fa_step43_%' LOOP
            IF has_function_privilege(principal, routine.oid, 'EXECUTE') IS DISTINCT FROM
                (CASE principal
                WHEN 'fa_step43_platform' THEN routine.rolname = 'faceaccess_activation_approval_owner'
                WHEN 'fa_step43_password' THEN routine.rolname IN ('faceaccess_activation_password_lookup_owner',
                    'faceaccess_activation_password_result_owner')
                WHEN 'fa_step43_mfa' THEN routine.rolname IN ('faceaccess_activation_totp_owner',
                    'faceaccess_activation_finalize_owner')
                ELSE false END) THEN
                RAISE EXCEPTION 'Unexpected activation execute grant for %', routine.proname;
            END IF;
        END LOOP;
    END LOOP;
    IF total <> 15 THEN RAISE EXCEPTION 'Expected fifteen activation entry points'; END IF;
    IF has_column_privilege('faceaccess_activation_eligibility_owner', 'faceaccess.user_credential', 'secret_hash', 'SELECT')
       OR has_column_privilege('faceaccess_activation_eligibility_owner', 'faceaccess.user_credential', 'mfa_secret_encrypted', 'SELECT')
       OR has_column_privilege('faceaccess_activation_password_result_owner', 'faceaccess.user_credential', 'secret_hash', 'SELECT')
       OR has_column_privilege('faceaccess_activation_totp_owner', 'faceaccess.user_credential', 'secret_hash', 'SELECT')
       OR has_column_privilege('faceaccess_activation_finalize_owner', 'faceaccess.app_user', 'role_id', 'UPDATE') THEN
        RAISE EXCEPTION 'Verifier or role mutation privilege leaked';
    END IF;
END;
$test$;
\echo Verified 23 forced-RLS application tables, one private flow relation, and exact activation EXECUTE grants.
