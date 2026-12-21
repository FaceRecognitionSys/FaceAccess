-- A transaction stamp prevents stale session settings from authorizing a later
-- transaction on a reused connection. Neither setting proves caller identity.
CREATE FUNCTION faceaccess.current_tenant_id()
RETURNS bigint
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog
AS $tenant$
    SELECT CASE
        WHEN tenant_id ~ '^[1-9][0-9]{0,18}$'
             AND pg_input_is_valid(tenant_id, 'bigint')
             AND current_setting('app.tenant_context_stamp', true) =
                 (pg_current_xact_id_if_assigned()::text || ':' || tenant_id)
        THEN tenant_id::bigint
    END
    FROM (SELECT current_setting('app.organization_id', true) AS tenant_id) AS context;
$tenant$;

-- Call only after the backend or a reviewed routine verifies tenant authority.
-- No service receives this helper or any business routine in this migration.
CREATE FUNCTION faceaccess.set_tenant_context(tenant_id bigint)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog
AS $tenant$
DECLARE
    transaction_prefix text;
    requested_stamp text;
    existing_stamp text;
BEGIN
    IF tenant_id IS NULL OR tenant_id <= 0 THEN
        RAISE EXCEPTION 'Tenant context requires a positive organization ID' USING ERRCODE = '22023';
    END IF;

    transaction_prefix := pg_current_xact_id()::text || ':';
    requested_stamp := transaction_prefix || tenant_id::text;
    existing_stamp := current_setting('app.tenant_context_stamp', true);
    IF starts_with(existing_stamp, transaction_prefix) AND existing_stamp <> requested_stamp THEN
        RAISE EXCEPTION 'Tenant context cannot switch within a transaction' USING ERRCODE = '22023';
    END IF;

    PERFORM set_config('app.organization_id', tenant_id::text, true);
    PERFORM set_config('app.tenant_context_stamp', requested_stamp, true);
END;
$tenant$;

DO $policies$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'organization', 'role', 'role_capability', 'app_user', 'user_credential', 'auth_session',
        'auth_refresh_token', 'location', 'zone', 'access_point', 'device', 'access_plan', 'user_access_plan',
        'permission', 'biometric_consent', 'face_data', 'access_log', 'gate_command', 'gate_event',
        'audit_log', 'notification_preference', 'notification', 'notification_delivery_event'
    ] LOOP
        EXECUTE format('ALTER TABLE faceaccess.%I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE faceaccess.%I FORCE ROW LEVEL SECURITY', table_name);
        -- Restrictive policies do not permit access on their own. Future
        -- migrations must add a role- and operation-specific permissive policy.
        EXECUTE format(
            'CREATE POLICY tenant_boundary ON faceaccess.%I AS RESTRICTIVE FOR ALL TO PUBLIC
             USING (organization_id = (SELECT faceaccess.current_tenant_id()))
             WITH CHECK (organization_id = (SELECT faceaccess.current_tenant_id()))',
            table_name
        );
    END LOOP;
END;
$policies$;

REVOKE ALL ON SCHEMA faceaccess, faceaccess_api
    FROM PUBLIC, faceaccess_runtime, faceaccess_authentication, faceaccess_provisioning,
    faceaccess_notification, faceaccess_retention;
REVOKE ALL ON ALL TABLES IN SCHEMA faceaccess, faceaccess_api
    FROM PUBLIC, faceaccess_runtime, faceaccess_authentication, faceaccess_provisioning,
    faceaccess_notification, faceaccess_retention;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA faceaccess, faceaccess_api
    FROM PUBLIC, faceaccess_runtime, faceaccess_authentication, faceaccess_provisioning,
    faceaccess_notification, faceaccess_retention;
REVOKE ALL ON ALL ROUTINES IN SCHEMA faceaccess, faceaccess_api
    FROM PUBLIC, faceaccess_runtime, faceaccess_authentication, faceaccess_provisioning,
    faceaccess_notification, faceaccess_retention;
