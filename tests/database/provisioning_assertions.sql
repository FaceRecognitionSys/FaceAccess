\set ON_ERROR_STOP on
DO $test$
DECLARE
    tenant_id bigint;
BEGIN
    IF current_database() <> 'faceaccess_role_test' THEN
        RAISE EXCEPTION 'Expected the disposable database';
    END IF;
    SELECT organization_id INTO STRICT tenant_id FROM faceaccess.organization WHERE slug = 'provisioning-test';
    IF (SELECT count(*) FROM faceaccess.organization) <> 3
       OR (SELECT count(*) FROM faceaccess.role) <> 4
       OR (SELECT count(*) FROM faceaccess.role_capability) <> 14
       OR (SELECT count(*) FROM faceaccess.app_user) <> 1
       OR (SELECT count(*) FROM faceaccess.audit_log) <> 2
       OR EXISTS (SELECT FROM faceaccess.user_credential)
       OR EXISTS (SELECT FROM faceaccess.auth_session)
       OR EXISTS (SELECT FROM faceaccess.auth_refresh_token) THEN
        RAISE EXCEPTION 'Provisioning, rollback or credential separation produced unexpected rows';
    END IF;

    IF (SELECT array_agg(name ORDER BY name) FROM faceaccess.role WHERE organization_id = tenant_id AND is_system_role)
          IS DISTINCT FROM ARRAY['Administrator','Authorized User','Receptionist/Operator','Visitor']::varchar[]
       OR (SELECT count(*) FROM faceaccess.role_capability c JOIN faceaccess.role r USING (organization_id, role_id)
           WHERE organization_id = tenant_id AND r.name = 'Administrator') <> 13
       OR NOT EXISTS (SELECT FROM faceaccess.role_capability c JOIN faceaccess.role r USING (organization_id, role_id)
           WHERE organization_id = tenant_id AND r.name = 'Receptionist/Operator' AND c.capability_code = 'view_access_logs')
       OR NOT EXISTS (SELECT FROM faceaccess.app_user u JOIN faceaccess.role r USING (organization_id, role_id)
           WHERE organization_id = tenant_id AND u.username = 'first.admin' AND NOT u.is_active AND r.name = 'Administrator')
       OR NOT EXISTS (SELECT FROM faceaccess.audit_log WHERE organization_id = tenant_id
           AND target_id = tenant_id AND action = 'organization_provisioned' AND outcome = 'SUCCESS'
           AND actor_type = 'SYSTEM' AND actor_user_id IS NULL AND target_type = 'organization'
           AND request_id = '00000000-0000-0000-0000-000000000701'
           AND metadata = '{"database_principal":"fa_rls_provisioning"}'::jsonb)
       OR NOT EXISTS (SELECT FROM faceaccess.organization WHERE organization_id = 1 AND slug = 'rls-fixture-a')
       OR NOT EXISTS (SELECT FROM faceaccess.organization WHERE organization_id = 2 AND slug = 'rls-fixture-b') THEN
        RAISE EXCEPTION 'Incorrect seeded identities, audit event or tenant isolation';
    END IF;
END;
$test$;
\echo Migration 0007 provisioning, rollback, caller authorization and tenant isolation passed.
