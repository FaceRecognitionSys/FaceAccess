\set ON_ERROR_STOP on
\ir enrollment_inputs.sql
-- Test-only aging and preexisting revoked credential. No real verifier.
UPDATE faceaccess.audit_log SET occurred_at = clock_timestamp() - interval '11 minutes'
WHERE action = 'initial_admin_enrollment_authorized' AND request_id = '00000000-0000-0000-0000-000000000804';
INSERT INTO faceaccess.user_credential (organization_id,user_id,credential_type,secret_hash,revoked_at)
VALUES (:existing_org,:existing_user,'PASSWORD',:'synthetic_hash',CURRENT_TIMESTAMP);
