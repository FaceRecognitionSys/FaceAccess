\set ON_ERROR_STOP on
DO $test$
BEGIN
    IF current_database() <> 'faceaccess_role_test' OR current_user <> 'fa_rls_probe'
       OR current_user <> session_user OR EXISTS (
           SELECT FROM pg_roles WHERE rolname = session_user AND (rolsuper OR rolbypassrls)
       ) OR NOT row_security_active('faceaccess.location') THEN
        RAISE EXCEPTION 'Expected an actual non-superuser under the migrated policies';
    END IF;
    IF faceaccess.current_tenant_id() IS NOT NULL OR EXISTS (SELECT FROM faceaccess.location) THEN
        RAISE EXCEPTION 'Missing context leaked rows';
    END IF;
    BEGIN
        INSERT INTO faceaccess.location (organization_id, location_id, name, address, time_zone, updated_at)
        OVERRIDING SYSTEM VALUE VALUES (1, 99, 'Denied', 'Synthetic', 'UTC', now());
        RAISE EXCEPTION 'Missing context permitted a write';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
END;
$test$;

DO $test$
DECLARE
    malformed text;
BEGIN
    FOREACH malformed IN ARRAY ARRAY['', ' ', 'abc', '0', '-1', '01', '+1', '1.0', '1 ', '9223372036854775808'] LOOP
        PERFORM set_config('app.organization_id', malformed, true);
        PERFORM set_config('app.tenant_context_stamp', pg_current_xact_id()::text || ':' || malformed, true);
        IF faceaccess.current_tenant_id() IS NOT NULL OR EXISTS (SELECT FROM faceaccess.location) THEN
            RAISE EXCEPTION 'Invalid context leaked rows: %', malformed;
        END IF;
        BEGIN
            INSERT INTO faceaccess.location (organization_id, location_id, name, address, time_zone, updated_at)
            OVERRIDING SYSTEM VALUE VALUES (1, 99, 'Denied', 'Synthetic', 'UTC', now());
            RAISE EXCEPTION 'Invalid context permitted a write: %', malformed;
        EXCEPTION WHEN insufficient_privilege THEN NULL;
        END;
    END LOOP;
    BEGIN
        PERFORM faceaccess.set_tenant_context(0);
        RAISE EXCEPTION 'Initializer accepted a nonpositive ID';
    EXCEPTION WHEN invalid_parameter_value THEN NULL;
    END;
END;
$test$;

BEGIN;
SELECT faceaccess.set_tenant_context(1);
SELECT current_setting('app.tenant_context_stamp') AS stale_stamp \gset
DO $test$
DECLARE
    affected integer;
BEGIN
    IF faceaccess.current_tenant_id() IS DISTINCT FROM 1::bigint
       OR (SELECT array_agg(name) FROM faceaccess.location) IS DISTINCT FROM ARRAY['Site A']::varchar[] THEN
        RAISE EXCEPTION 'Valid context did not isolate tenant A';
    END IF;
    IF EXISTS (SELECT FROM faceaccess.audit_log) THEN
        RAISE EXCEPTION 'A restrictive policy alone permitted reads';
    END IF;
    INSERT INTO faceaccess.location (organization_id, location_id, name, address, time_zone, updated_at)
    OVERRIDING SYSTEM VALUE VALUES (1, 2, 'Own tenant', 'Synthetic', 'UTC', now());
    UPDATE faceaccess.location SET name = 'Updated own tenant' WHERE organization_id = 1 AND location_id = 2;
    GET DIAGNOSTICS affected = ROW_COUNT;
    IF affected <> 1 THEN RAISE EXCEPTION 'Same-tenant update did not succeed'; END IF;
    UPDATE faceaccess.location SET name = 'Cross-tenant mutation' WHERE organization_id = 2;
    GET DIAGNOSTICS affected = ROW_COUNT;
    IF affected <> 0 THEN RAISE EXCEPTION 'Cross-tenant update reached rows'; END IF;

    BEGIN
        INSERT INTO faceaccess.location (organization_id, location_id, name, address, time_zone, updated_at)
        OVERRIDING SYSTEM VALUE VALUES (2, 99, 'Denied', 'Synthetic', 'UTC', now());
        RAISE EXCEPTION 'Cross-tenant insert succeeded';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        PERFORM faceaccess.set_tenant_context(2);
        RAISE EXCEPTION 'Tenant context switched inside a transaction';
    EXCEPTION WHEN invalid_parameter_value THEN NULL;
    END;
    BEGIN
        PERFORM set_config('row_security', 'off', true);
        PERFORM organization_id FROM faceaccess.location;
        RAISE EXCEPTION 'row_security=off bypassed the migrated policies';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        TRUNCATE faceaccess.location;
        RAISE EXCEPTION 'Probe received TRUNCATE';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
END;
$test$;
COMMIT;

-- Reuse this same connection. Test both normal transaction cleanup and a
-- session-level replay of tenant A's old settings, even with a new assigned xid.
DO $test$
BEGIN
    IF faceaccess.current_tenant_id() IS NOT NULL OR EXISTS (SELECT FROM faceaccess.location) THEN
        RAISE EXCEPTION 'Tenant context leaked after COMMIT';
    END IF;
END;
$test$;
SELECT set_config('app.organization_id', '1', false) IS NOT NULL AS stale_id_set;
SELECT set_config('app.tenant_context_stamp', :'stale_stamp', false) IS NOT NULL AS stale_stamp_set;
DO $test$
BEGIN
    PERFORM pg_current_xact_id();
    IF faceaccess.current_tenant_id() IS NOT NULL OR EXISTS (SELECT FROM faceaccess.location) THEN
        RAISE EXCEPTION 'Stale session-level context leaked across transactions';
    END IF;
END;
$test$;
BEGIN;
SELECT faceaccess.set_tenant_context(2);
DO $test$
BEGIN
    IF (SELECT array_agg(name) FROM faceaccess.location) IS DISTINCT FROM ARRAY['Site B']::varchar[] THEN
        RAISE EXCEPTION 'Reused connection did not isolate tenant B';
    END IF;
END;
$test$;
ROLLBACK;
DO $test$
BEGIN
    IF faceaccess.current_tenant_id() IS NOT NULL OR EXISTS (SELECT FROM faceaccess.location) THEN
        RAISE EXCEPTION 'Tenant context leaked after ROLLBACK';
    END IF;
END;
$test$;
\echo Verified real non-superuser RLS reads, writes, invalid context and connection reuse.
