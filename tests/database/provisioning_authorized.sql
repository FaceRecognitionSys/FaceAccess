\set ON_ERROR_STOP on

DO $test$
DECLARE
    denied_sql text;
BEGIN
    IF current_database() <> 'faceaccess_role_test' OR session_user <> 'fa_rls_provisioning'
       OR current_user <> session_user OR EXISTS (
           SELECT FROM pg_roles WHERE rolname = session_user AND (rolsuper OR rolbypassrls OR rolcreaterole)
       ) THEN
        RAISE EXCEPTION 'Expected the actual restricted provisioning login';
    END IF;

    FOREACH denied_sql IN ARRAY ARRAY[
        'SET ROLE faceaccess_provisioning_owner',
        'SELECT organization_id FROM faceaccess.organization',
        'SELECT secret_hash FROM faceaccess.user_credential',
        'SELECT faceaccess.set_tenant_context(1)'
    ] LOOP
        BEGIN
            EXECUTE denied_sql;
            RAISE EXCEPTION 'Provisioning login has an unexpected privilege: %', denied_sql;
        EXCEPTION WHEN insufficient_privilege THEN NULL;
        END;
    END LOOP;
END;
$test$;

SELECT * FROM faceaccess_api.provision_organization(
    'Test organization', ' Provisioning-Test ', 'Synthetic address',
    'Test', 'Administrator', ' First.Admin ', '00000000-0000-0000-0000-000000000701');

DO $test$
DECLARE
    violated_constraint text;
BEGIN
    BEGIN
        PERFORM faceaccess_api.provision_organization(
            'Duplicate', 'PROVISIONING-TEST', 'Synthetic', 'Test', 'Duplicate', 'duplicate',
            '00000000-0000-0000-0000-000000000702');
        RAISE EXCEPTION 'Duplicate organization was accepted';
    EXCEPTION WHEN unique_violation THEN
        GET STACKED DIAGNOSTICS violated_constraint = CONSTRAINT_NAME;
        IF violated_constraint <> 'organization_slug_key' THEN RAISE; END IF;
    END;
    BEGIN
        PERFORM faceaccess_api.provision_organization(
            'Invalid', 'invalid slug', 'Synthetic', 'Test', 'Invalid', 'invalid',
            '00000000-0000-0000-0000-000000000703');
        RAISE EXCEPTION 'Invalid identity was accepted';
    EXCEPTION WHEN invalid_parameter_value THEN NULL;
    END;
    BEGIN
        PERFORM faceaccess_api.provision_organization(
            'Forced rollback', 'forced-rollback', 'Synthetic', 'Test', 'Rollback', 'rollback',
            '00000000-0000-0000-0000-000000000707');
        RAISE EXCEPTION 'Synthetic audit failure did not abort provisioning';
    EXCEPTION WHEN SQLSTATE 'P7007' THEN NULL;
    END;
END;
$test$;

-- A caller-controlled context cannot turn onboarding into an existing-tenant write.
DO $test$
BEGIN
    PERFORM set_config('app.organization_id', '1', true);
    PERFORM set_config('app.tenant_context_stamp', pg_current_xact_id()::text || ':1', true);
    BEGIN
        PERFORM faceaccess_api.provision_organization(
            'Existing context', 'wrong-context', 'Synthetic', 'Test', 'Context', 'context',
            '00000000-0000-0000-0000-000000000704');
        RAISE EXCEPTION 'Provisioning accepted a preexisting tenant context';
    EXCEPTION WHEN invalid_parameter_value THEN NULL;
    END;
END;
$test$;
\echo Provisioning-only login created one tenant and rejected duplicate, invalid and pre-context requests.
