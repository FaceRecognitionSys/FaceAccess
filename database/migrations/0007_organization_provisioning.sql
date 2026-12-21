DO $check$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_roles WHERE rolname = 'faceaccess_provisioning_owner'
            AND NOT (rolcanlogin OR rolinherit OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'Run the privileged provisioning routine-owner bootstrap before migration 0007';
    END IF;
    IF NOT pg_has_role('faceaccess_owner', 'faceaccess_provisioning_owner', 'SET')
       OR (SELECT count(*) FROM pg_auth_members
           WHERE roleid = 'faceaccess_provisioning_owner'::regrole
              OR member = 'faceaccess_provisioning_owner'::regrole) <> 1
       OR NOT EXISTS (
           SELECT FROM pg_auth_members WHERE roleid = 'faceaccess_provisioning_owner'::regrole
             AND member = 'faceaccess_owner'::regrole
             AND set_option AND NOT inherit_option AND NOT admin_option
       ) THEN
        RAISE EXCEPTION 'Unexpected provisioning routine-owner membership';
    END IF;
END;
$check$;

GRANT USAGE ON SCHEMA faceaccess TO faceaccess_provisioning_owner;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_provisioning_owner;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(), faceaccess.set_tenant_context(bigint)
    TO faceaccess_provisioning_owner;
GRANT USAGE ON SEQUENCE faceaccess.organization_organization_id_seq, faceaccess.role_role_id_seq,
    faceaccess.app_user_user_id_seq TO faceaccess_provisioning_owner;

GRANT INSERT (organization_id, name, slug, address, updated_at)
    ON faceaccess.organization TO faceaccess_provisioning_owner;
GRANT INSERT (organization_id, role_id, name, is_system_role)
    ON faceaccess.role TO faceaccess_provisioning_owner;
GRANT INSERT (organization_id, role_id, capability_code)
    ON faceaccess.role_capability TO faceaccess_provisioning_owner;
GRANT INSERT (organization_id, user_id, role_id, first_name, last_name, username, is_active, updated_at)
    ON faceaccess.app_user TO faceaccess_provisioning_owner;
GRANT INSERT (organization_id, actor_type, action, target_type, target_id, outcome, request_id, metadata)
    ON faceaccess.audit_log TO faceaccess_provisioning_owner;

-- Allocate an organization ID before inserting so the restrictive tenant
-- boundary remains in effect even for the first row. No pre-context exception.
CREATE POLICY provisioning_insert ON faceaccess.organization FOR INSERT TO faceaccess_provisioning_owner
    WITH CHECK (organization_id = (SELECT faceaccess.current_tenant_id()));
CREATE POLICY provisioning_insert ON faceaccess.role FOR INSERT TO faceaccess_provisioning_owner
    WITH CHECK (organization_id = (SELECT faceaccess.current_tenant_id()));
CREATE POLICY provisioning_insert ON faceaccess.role_capability FOR INSERT TO faceaccess_provisioning_owner
    WITH CHECK (organization_id = (SELECT faceaccess.current_tenant_id()));
CREATE POLICY provisioning_insert ON faceaccess.app_user FOR INSERT TO faceaccess_provisioning_owner
    WITH CHECK (organization_id = (SELECT faceaccess.current_tenant_id()));
CREATE POLICY provisioning_insert ON faceaccess.audit_log FOR INSERT TO faceaccess_provisioning_owner
    WITH CHECK (organization_id = (SELECT faceaccess.current_tenant_id()));

CREATE FUNCTION faceaccess_api.provision_organization(
    p_name text,
    p_slug text,
    p_address text,
    p_admin_first_name text,
    p_admin_last_name text,
    p_admin_username text,
    p_request_id uuid
)
RETURNS TABLE (organization_id bigint, administrator_user_id bigint)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET row_security = on
AS $provision$
DECLARE
    slug_normalized text := lower(btrim(p_slug));
    username_normalized text := lower(btrim(p_admin_username));
    new_organization_id bigint;
    new_admin_id bigint;
    admin_role_id bigint;
    operator_role_id bigint;
    recorded_time timestamptz := statement_timestamp();
BEGIN
    IF faceaccess.current_tenant_id() IS NOT NULL THEN
        RAISE EXCEPTION 'Provisioning requires a transaction without an existing tenant context'
            USING ERRCODE = '22023';
    END IF;
    IF p_request_id IS NULL
       OR (btrim(p_name) ~ '[^[:space:]]' AND length(btrim(p_name)) <= 100
           AND slug_normalized ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND length(slug_normalized) <= 100
           AND btrim(p_address) ~ '[^[:space:]]' AND length(btrim(p_address)) <= 255
           AND btrim(p_admin_first_name) ~ '[^[:space:]]' AND length(btrim(p_admin_first_name)) <= 100
           AND btrim(p_admin_last_name) ~ '[^[:space:]]' AND length(btrim(p_admin_last_name)) <= 100
           AND username_normalized ~ '[^[:space:]]' AND length(username_normalized) <= 100) IS NOT TRUE THEN
        RAISE EXCEPTION 'Invalid organization or initial administrator identity'
            USING ERRCODE = '22023';
    END IF;

    new_organization_id := nextval('faceaccess.organization_organization_id_seq'::regclass);
    PERFORM faceaccess.set_tenant_context(new_organization_id);
    INSERT INTO faceaccess.organization (organization_id, name, slug, address, updated_at)
    OVERRIDING SYSTEM VALUE
    VALUES (new_organization_id, btrim(p_name), slug_normalized, btrim(p_address), recorded_time);

    admin_role_id := nextval('faceaccess.role_role_id_seq'::regclass);
    operator_role_id := nextval('faceaccess.role_role_id_seq'::regclass);
    INSERT INTO faceaccess.role (organization_id, role_id, name, is_system_role)
    OVERRIDING SYSTEM VALUE
    VALUES (new_organization_id, admin_role_id, 'Administrator', true),
           (new_organization_id, operator_role_id, 'Receptionist/Operator', true),
           (new_organization_id, nextval('faceaccess.role_role_id_seq'::regclass), 'Authorized User', true),
           (new_organization_id, nextval('faceaccess.role_role_id_seq'::regclass), 'Visitor', true);

    INSERT INTO faceaccess.role_capability (organization_id, role_id, capability_code)
    SELECT new_organization_id, admin_role_id, capability
    FROM unnest(ARRAY[
        'manage_users', 'manage_roles', 'manage_locations', 'manage_devices', 'manage_access_plans',
        'manage_subscriptions', 'manage_access_permissions', 'view_access_logs', 'view_audit_logs',
        'manual_gate_control', 'manage_biometrics', 'view_notification_history', 'receive_security_alerts'
    ]) AS defaults(capability)
    UNION ALL
    SELECT new_organization_id, operator_role_id, 'view_access_logs';

    new_admin_id := nextval('faceaccess.app_user_user_id_seq'::regclass);
    INSERT INTO faceaccess.app_user
        (organization_id, user_id, role_id, first_name, last_name, username, is_active, updated_at)
    OVERRIDING SYSTEM VALUE
    VALUES (new_organization_id, new_admin_id, admin_role_id, btrim(p_admin_first_name),
            btrim(p_admin_last_name), username_normalized, false, recorded_time);

    INSERT INTO faceaccess.audit_log
        (organization_id, actor_type, action, target_type, target_id, outcome, request_id, metadata)
    VALUES (new_organization_id, 'SYSTEM', 'organization_provisioned', 'organization', new_organization_id,
            'SUCCESS', p_request_id, jsonb_build_object('database_principal', session_user));

    RETURN QUERY SELECT new_organization_id, new_admin_id;
END;
$provision$;

REVOKE ALL ON FUNCTION faceaccess_api.provision_organization(text, text, text, text, text, text, uuid) FROM PUBLIC;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_provisioning;
GRANT EXECUTE ON FUNCTION faceaccess_api.provision_organization(text, text, text, text, text, text, uuid)
    TO faceaccess_provisioning;
ALTER FUNCTION faceaccess_api.provision_organization(text, text, text, text, text, text, uuid)
    OWNER TO faceaccess_provisioning_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_provisioning_owner;
