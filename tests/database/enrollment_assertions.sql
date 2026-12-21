\set ON_ERROR_STOP on
\ir enrollment_inputs.sql
DO $test$
DECLARE
    expected_hash text := '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A',22) || '$' || repeat('A',43);
BEGIN
    IF (SELECT count(*) FROM faceaccess.organization) <> 8
       OR (SELECT count(*) FROM faceaccess.app_user) <> 6
       OR (SELECT count(*) FROM faceaccess.role) <> 24
       OR (SELECT count(*) FROM faceaccess.role_capability) <> 84
       OR EXISTS (SELECT FROM faceaccess.app_user WHERE is_active OR deleted_at IS NOT NULL)
       OR EXISTS (SELECT FROM faceaccess.auth_session)
       OR EXISTS (SELECT FROM faceaccess.auth_refresh_token)
       OR (SELECT count(*) FROM faceaccess.user_credential) <> 4
       OR (SELECT count(*) FROM faceaccess.user_credential WHERE revoked_at IS NULL) <> 3
       OR EXISTS (SELECT FROM faceaccess.user_credential WHERE credential_type <> 'PASSWORD'
           OR secret_hash IS DISTINCT FROM expected_hash OR mfa_secret_encrypted IS NOT NULL)
       OR (SELECT count(*) FROM faceaccess.audit_log WHERE action = 'initial_admin_enrollment_authorized') <> 6
       OR (SELECT count(*) FROM faceaccess.audit_log WHERE action = 'initial_admin_password_enrolled') <> 3 THEN
        RAISE EXCEPTION 'Unexpected enrollment outcome, activation, credential or audit count';
    END IF;
    IF EXISTS (
        SELECT FROM faceaccess.organization o JOIN faceaccess.app_user u USING (organization_id)
        WHERE (o.slug IN ('provisioning-test','enroll-rollback','enroll-race')) <>
            EXISTS (SELECT FROM faceaccess.user_credential c
                WHERE c.organization_id = o.organization_id AND c.user_id = u.user_id AND c.revoked_at IS NULL)
    ) OR EXISTS (
        SELECT FROM faceaccess.audit_log a
        WHERE a.action = 'initial_admin_password_enrolled'
          AND (a.actor_type <> 'SYSTEM' OR a.actor_user_id IS NOT NULL OR a.outcome <> 'SUCCESS'
               OR a.target_type <> 'app_user' OR a.metadata->>'database_principal' <> 'fa_rls_authentication'
               OR a.metadata - 'database_principal' - 'provisioning_request_id' <> '{}'::jsonb
               OR NOT EXISTS (SELECT FROM faceaccess.audit_log p
                   WHERE p.organization_id = a.organization_id AND p.target_id = a.target_id
                     AND p.request_id = a.request_id AND p.action = 'initial_admin_enrollment_authorized'))
    ) OR (SELECT count(*) FROM faceaccess.audit_log a JOIN faceaccess.app_user u USING (organization_id)
        WHERE a.action = 'organization_provisioned' AND a.metadata->'administrator_user_id' = to_jsonb(u.user_id)) <> 5
       OR NOT EXISTS (SELECT FROM faceaccess.organization WHERE organization_id = 1 AND slug = 'rls-fixture-a')
       OR NOT EXISTS (SELECT FROM faceaccess.organization WHERE organization_id = 2 AND slug = 'rls-fixture-b') THEN
        RAISE EXCEPTION 'Incorrect bound identity, proof, tenant isolation or audit metadata';
    END IF;
END;
$test$;
\echo Migration 0008 stored exactly one password each for three authorized inactive administrators and preserved MFA and tenant boundaries.
