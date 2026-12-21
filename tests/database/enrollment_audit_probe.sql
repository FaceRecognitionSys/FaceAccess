\set ON_ERROR_STOP on
DO $test$
DECLARE
    reserved_action text;
BEGIN
    IF current_database() <> 'faceaccess_role_test' OR session_user <> 'fa_rls_probe'
       OR current_user <> session_user THEN
        RAISE EXCEPTION 'Expected the actual isolated audit probe login';
    END IF;
    PERFORM faceaccess.set_tenant_context(1);
    FOREACH reserved_action IN ARRAY ARRAY[
        'organization_provisioned', 'initial_admin_enrollment_authorized', 'initial_admin_password_enrolled'
    ] LOOP
        BEGIN
            INSERT INTO faceaccess.audit_log (organization_id,actor_type,action,target_type,target_id,outcome,request_id)
            VALUES (1,'SYSTEM',reserved_action,'app_user',1,'SUCCESS','00000000-0000-0000-0000-000000000898');
            RAISE EXCEPTION 'Generic tenant audit writer forged reserved onboarding evidence';
        EXCEPTION WHEN insufficient_privilege THEN NULL;
        END;
    END LOOP;
END;
$test$;
\echo Reserved onboarding evidence resisted a generic tenant audit writer.
