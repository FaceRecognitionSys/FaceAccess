\set ON_ERROR_STOP on
DO $test$
DECLARE
    routine oid := 'faceaccess_api.provision_organization(text,text,text,text,text,text,uuid)'::regprocedure;
    target oid;
BEGIN
    IF current_database() <> 'faceaccess_role_test'
       OR (SELECT array_agg(version ORDER BY version) FROM faceaccess.schema_migrations)
          IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7] THEN
        RAISE EXCEPTION 'Expected the disposable database through 0007';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_proc WHERE oid=routine AND prosecdef
        AND proowner='faceaccess_provisioning_owner'::regrole)
       OR EXISTS (SELECT FROM pg_roles WHERE rolname='faceaccess_provisioning_owner'
            AND (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication))
       OR has_function_privilege('public', routine, 'EXECUTE')
       OR NOT has_function_privilege('faceaccess_provisioning', routine, 'EXECUTE')
       OR has_function_privilege('faceaccess_provisioning', routine, 'EXECUTE WITH GRANT OPTION')
       OR pg_has_role('faceaccess_provisioning', 'faceaccess_provisioning_owner', 'MEMBER')
       OR has_schema_privilege('faceaccess_provisioning_owner', 'faceaccess_api', 'CREATE')
       OR has_schema_privilege('faceaccess_provisioning_owner', 'faceaccess', 'CREATE') THEN
        RAISE EXCEPTION 'Unexpected provisioning role or routine authority';
    END IF;
    FOR target IN SELECT oid FROM pg_class WHERE relnamespace='faceaccess'::regnamespace AND relkind='r' LOOP
        IF has_any_column_privilege('faceaccess_provisioning_owner', target, 'SELECT, UPDATE, REFERENCES')
           OR has_table_privilege('faceaccess_provisioning_owner', target, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
           OR has_table_privilege('faceaccess_provisioning_owner', target, 'INSERT')
           OR (has_any_column_privilege('faceaccess_provisioning_owner', target, 'INSERT')
               <> (target IN ('faceaccess.organization'::regclass, 'faceaccess.role'::regclass,
                   'faceaccess.role_capability'::regclass, 'faceaccess.app_user'::regclass, 'faceaccess.audit_log'::regclass))) THEN
            RAISE EXCEPTION 'Unexpected definer privileges on %', target::regclass;
        END IF;
    END LOOP;
    IF has_column_privilege('faceaccess_provisioning_owner','faceaccess.app_user','email_encrypted','INSERT')
       OR has_column_privilege('faceaccess_provisioning_owner','faceaccess.audit_log','actor_user_id','INSERT') THEN
        RAISE EXCEPTION 'Provisioning owner can insert unrelated contact or actor data';
    END IF;
END;
$test$;

-- Fail the final audit insert after the organization, roles and user are written.
CREATE FUNCTION faceaccess.test_reject_provisioning_audit()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog
AS $test$
BEGIN
    RAISE EXCEPTION 'Synthetic provisioning audit failure' USING ERRCODE = 'P7007';
END;
$test$;
CREATE TRIGGER test_reject_provisioning_audit BEFORE INSERT ON faceaccess.audit_log
    FOR EACH ROW WHEN (NEW.request_id = '00000000-0000-0000-0000-000000000707'::uuid)
    EXECUTE FUNCTION faceaccess.test_reject_provisioning_audit();
