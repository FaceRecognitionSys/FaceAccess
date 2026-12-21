\set ON_ERROR_STOP on
DO $test$
BEGIN
    IF current_database() <> 'faceaccess_role_test' OR current_user <> session_user
       OR EXISTS (SELECT FROM pg_roles WHERE rolname = session_user AND (rolsuper OR rolbypassrls)) THEN
        RAISE EXCEPTION 'Expected an actual non-superuser in the disposable database';
    END IF;
    BEGIN
        PERFORM faceaccess_api.provision_organization(
            'Unauthorized', 'unauthorized-fixture', 'Synthetic', 'Test', 'Denied', 'denied',
            '00000000-0000-0000-0000-000000000705');
        RAISE EXCEPTION 'Unauthorized caller provisioned an organization';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
END;
$test$;
