\set ON_ERROR_STOP on
SELECT set_config('test.service_role', :'service_role', false);

DO $test$
DECLARE
    denied_sql text;
    role_name name;
BEGIN
    IF current_database() <> 'faceaccess_role_test'
       OR current_user <> session_user
       OR EXISTS (SELECT FROM pg_roles WHERE rolname = session_user
           AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication))
       OR NOT pg_has_role(session_user, current_setting('test.service_role'), 'USAGE') THEN
        RAISE EXCEPTION 'Use an actual unprivileged service test login';
    END IF;

    FOREACH role_name IN ARRAY ARRAY[
        'faceaccess_owner', 'faceaccess_migration', 'faceaccess_runtime', 'faceaccess_authentication',
        'faceaccess_provisioning', 'faceaccess_notification', 'faceaccess_retention'
    ]::name[] LOOP
        BEGIN
            EXECUTE format('SET ROLE %I', role_name);
            RAISE EXCEPTION 'Service login unexpectedly assumed %', role_name;
        EXCEPTION WHEN insufficient_privilege THEN NULL;
        END;
    END LOOP;

    PERFORM set_config('app.organization_id', '1', true);
    PERFORM set_config('app.tenant_context_stamp', pg_current_xact_id()::text || ':1', true);
    FOREACH denied_sql IN ARRAY ARRAY[
        'SELECT organization_id FROM faceaccess.organization',
        'SELECT token_hash FROM faceaccess.auth_refresh_token',
        'SELECT embedding_encrypted FROM faceaccess.face_data',
        'SELECT * FROM faceaccess.schema_migrations',
        'SELECT faceaccess.current_tenant_id()',
        'SELECT faceaccess.set_tenant_context(1)',
        'SELECT nextval(''faceaccess.organization_organization_id_seq'')',
        'CREATE TEMP TABLE forbidden_temp (id integer)',
        'CREATE TABLE public.forbidden_table (id integer)',
        'CREATE TABLE faceaccess_api.forbidden_table (id integer)',
        'CREATE ROLE forbidden_role',
        'ALTER TABLE faceaccess.organization DISABLE ROW LEVEL SECURITY',
        'TRUNCATE faceaccess.audit_log'
    ] LOOP
        BEGIN
            EXECUTE denied_sql;
            RAISE EXCEPTION 'Unexpected privilege for %: %', session_user, denied_sql;
        EXCEPTION WHEN insufficient_privilege THEN NULL;
        END;
    END LOOP;
END;
$test$;
\echo Verified a real service login cannot escalate or directly access FaceAccess objects.
