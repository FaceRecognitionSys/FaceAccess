-- Test-only grants and synthetic data. Never run this fixture against a deployed database.
\set ON_ERROR_STOP on
DO $guard$
BEGIN
    IF current_database() <> 'faceaccess_role_test' THEN
        RAISE EXCEPTION 'Security fixture requires the disposable test database';
    END IF;
END;
$guard$;

BEGIN;
INSERT INTO faceaccess.organization (organization_id, name, slug, address, updated_at)
    OVERRIDING SYSTEM VALUE
    VALUES (1, 'Test A', 'rls-fixture-a', 'Synthetic', now()),
           (2, 'Test B', 'rls-fixture-b', 'Synthetic', now());
INSERT INTO faceaccess.location (organization_id, location_id, name, address, time_zone, updated_at)
    OVERRIDING SYSTEM VALUE
    VALUES (1, 1, 'Site A', 'Synthetic', 'UTC', now()),
           (2, 1, 'Site B', 'Synthetic', 'UTC', now());
INSERT INTO faceaccess.audit_log (organization_id, actor_type, action, target_type, outcome)
    VALUES (1, 'SYSTEM', 'test-fixture', 'fixture', 'SUCCESS');

GRANT CONNECT ON DATABASE faceaccess_role_test TO fa_rls_probe;
GRANT USAGE ON SCHEMA faceaccess TO fa_rls_probe;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(), faceaccess.set_tenant_context(bigint)
    TO fa_rls_probe;
GRANT SELECT (organization_id, location_id, name),
      INSERT (organization_id, location_id, name, address, time_zone, updated_at),
      UPDATE (name) ON faceaccess.location TO fa_rls_probe;
GRANT SELECT (organization_id) ON faceaccess.audit_log TO fa_rls_probe;

-- Deliberately broad only for the probe role, so failures prove the actual
-- migrated restrictive USING/WITH CHECK clauses rather than a missing grant.
CREATE POLICY fixture_probe_select ON faceaccess.location FOR SELECT TO fa_rls_probe USING (true);
CREATE POLICY fixture_probe_insert ON faceaccess.location FOR INSERT TO fa_rls_probe WITH CHECK (true);
CREATE POLICY fixture_probe_update ON faceaccess.location FOR UPDATE TO fa_rls_probe USING (true) WITH CHECK (true);
COMMIT;
