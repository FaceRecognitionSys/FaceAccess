\set ON_ERROR_STOP on
DO $test$
DECLARE
    table_count integer;
    protected_count integer;
    object_id oid;
    principal name;
BEGIN
    IF current_database() <> 'faceaccess_role_test'
       OR (SELECT array_agg(version ORDER BY version) FROM faceaccess.schema_migrations)
          IS DISTINCT FROM ARRAY[1, 2, 3, 4, 5, 6] THEN
        RAISE EXCEPTION 'Expected the disposable database with migrations 0001 through 0006';
    END IF;

    SELECT count(*), count(*) FILTER (WHERE t.relrowsecurity AND t.relforcerowsecurity
        AND t.relowner = 'faceaccess_owner'::regrole
        AND EXISTS (
            SELECT FROM pg_policy p WHERE p.polrelid = t.oid AND p.polname = 'tenant_boundary'
                AND NOT p.polpermissive AND p.polcmd = '*' AND p.polroles = ARRAY[0::oid]
                AND p.polqual IS NOT NULL AND p.polwithcheck IS NOT NULL
        )) INTO table_count, protected_count
    FROM pg_class t
    WHERE t.relnamespace = 'faceaccess'::regnamespace AND t.relkind = 'r' AND t.relname <> 'schema_migrations';
    IF table_count <> 23 OR protected_count <> 23
       OR EXISTS (
           SELECT FROM pg_policy p JOIN pg_class t ON t.oid = p.polrelid
           WHERE t.relnamespace = 'faceaccess'::regnamespace AND p.polpermissive
       ) THEN
        RAISE EXCEPTION 'Expected 23 forced, restrictive-only table policies';
    END IF;

    FOREACH principal IN ARRAY ARRAY[
        'public', 'faceaccess_runtime', 'faceaccess_authentication', 'faceaccess_provisioning',
        'faceaccess_notification', 'faceaccess_retention'
    ]::name[] LOOP
        IF has_schema_privilege(principal, 'faceaccess', 'USAGE, CREATE')
           OR has_schema_privilege(principal, 'faceaccess_api', 'USAGE, CREATE') THEN
            RAISE EXCEPTION 'Unexpected schema access for %', principal;
        END IF;
        FOR object_id IN SELECT oid FROM pg_class WHERE relnamespace = 'faceaccess'::regnamespace AND relkind = 'r' LOOP
            IF has_any_column_privilege(principal, object_id, 'SELECT, INSERT, UPDATE, REFERENCES')
               OR has_table_privilege(principal, object_id, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
                RAISE EXCEPTION 'Unexpected table access for %', principal;
            END IF;
        END LOOP;
        FOR object_id IN SELECT oid FROM pg_class WHERE relnamespace = 'faceaccess'::regnamespace AND relkind = 'S' LOOP
            IF has_sequence_privilege(principal, object_id, 'SELECT, UPDATE, USAGE') THEN
                RAISE EXCEPTION 'Unexpected sequence access for %', principal;
            END IF;
        END LOOP;
        FOR object_id IN SELECT oid FROM pg_proc WHERE pronamespace IN ('faceaccess'::regnamespace, 'faceaccess_api'::regnamespace) LOOP
            IF has_function_privilege(principal, object_id, 'EXECUTE') THEN
                RAISE EXCEPTION 'Unexpected routine execution for %', principal;
            END IF;
        END LOOP;
    END LOOP;
END;
$test$;
\echo Verified 23 forced RLS tables and closed service ACLs.
