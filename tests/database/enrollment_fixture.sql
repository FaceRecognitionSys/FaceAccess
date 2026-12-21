\set ON_ERROR_STOP on
DO $test$
DECLARE
    approval oid := 'faceaccess_api.authorize_initial_admin_enrollment(bigint,bigint,uuid,uuid)'::regprocedure;
    enrollment oid := 'faceaccess_api.enroll_initial_admin_password(bigint,bigint,uuid,uuid,text)'::regprocedure;
    principal name;
BEGIN
    IF current_database() <> 'faceaccess_role_test'
       OR (SELECT array_agg(version ORDER BY version) FROM faceaccess.schema_migrations)
          IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8]
       OR (SELECT count(*) FROM pg_class WHERE relnamespace = 'faceaccess'::regnamespace
           AND relkind = 'r' AND relname <> 'schema_migrations') <> 23
       OR EXISTS (SELECT FROM pg_class WHERE relnamespace = 'faceaccess'::regnamespace
           AND relkind = 'r' AND relname <> 'schema_migrations' AND NOT (relrowsecurity AND relforcerowsecurity)) THEN
        RAISE EXCEPTION 'Expected all 23 forced-RLS tables through migration 0008';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_proc WHERE oid = approval AND prosecdef
                   AND proowner = 'faceaccess_enrollment_approval_owner'::regrole)
       OR NOT EXISTS (SELECT FROM pg_proc WHERE oid = enrollment AND prosecdef
                   AND proowner = 'faceaccess_enrollment_owner'::regrole)
       OR NOT has_function_privilege('faceaccess_provisioning', approval, 'EXECUTE')
       OR NOT has_function_privilege('faceaccess_authentication', enrollment, 'EXECUTE')
       OR has_function_privilege('faceaccess_provisioning', enrollment, 'EXECUTE')
       OR has_function_privilege('faceaccess_authentication', approval, 'EXECUTE')
       OR has_function_privilege('public', approval, 'EXECUTE')
       OR has_function_privilege('public', enrollment, 'EXECUTE') THEN
        RAISE EXCEPTION 'Unexpected enrollment routine grants';
    END IF;
    FOREACH principal IN ARRAY ARRAY['faceaccess_enrollment_approval_owner','faceaccess_enrollment_owner']::name[] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = principal
            AND (rolcanlogin OR rolinherit OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication))
           OR has_schema_privilege(principal, 'faceaccess_api', 'CREATE')
           OR has_schema_privilege(principal, 'faceaccess', 'CREATE')
           OR EXISTS (SELECT FROM pg_class WHERE relowner = principal::regrole)
           OR EXISTS (SELECT FROM pg_class WHERE relnamespace = 'faceaccess'::regnamespace AND relkind = 'r'
               AND (has_any_column_privilege(principal, oid, 'UPDATE, REFERENCES')
                    OR has_table_privilege(principal, oid, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
                    OR has_table_privilege(principal, oid, 'INSERT, SELECT'))) THEN
            RAISE EXCEPTION 'Unexpected definer authority for %', principal;
        END IF;
    END LOOP;
    IF has_any_column_privilege('faceaccess_enrollment_approval_owner', 'faceaccess.user_credential', 'SELECT, INSERT')
       OR has_column_privilege('faceaccess_enrollment_owner', 'faceaccess.user_credential', 'secret_hash', 'SELECT')
       OR has_any_column_privilege('faceaccess_enrollment_owner', 'faceaccess.app_user', 'INSERT, UPDATE')
       OR has_any_column_privilege('faceaccess_enrollment_owner', 'faceaccess.auth_session', 'INSERT, SELECT')
       OR has_any_column_privilege('faceaccess_enrollment_owner', 'faceaccess.role_capability', 'INSERT, SELECT')
       OR NOT has_column_privilege('faceaccess_enrollment_owner', 'faceaccess.user_credential', 'secret_hash', 'INSERT') THEN
        RAISE EXCEPTION 'Enrollment exceeds the initial password-write boundary';
    END IF;
END;
$test$;

CREATE FUNCTION faceaccess.test_reject_enrollment_audit()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $test$
BEGIN
    IF current_setting('test.force_enrollment_failure', true) = 'on' THEN
        RAISE EXCEPTION 'Synthetic enrollment audit failure' USING ERRCODE = 'P8008';
    END IF;
    RETURN NEW;
END;
$test$;
CREATE TRIGGER test_reject_enrollment_audit BEFORE INSERT ON faceaccess.audit_log
    FOR EACH ROW WHEN (NEW.action = 'initial_admin_password_enrolled')
    EXECUTE FUNCTION faceaccess.test_reject_enrollment_audit();

-- Fixture-only generic audit writer. Its permissive policy cannot override
-- the reserved-action restrictive policy, even in the correct tenant.
GRANT INSERT (organization_id, actor_type, action, target_type, target_id, outcome, request_id)
    ON faceaccess.audit_log TO fa_rls_probe;
CREATE POLICY fixture_probe_audit_insert ON faceaccess.audit_log
    FOR INSERT TO fa_rls_probe WITH CHECK (true);
