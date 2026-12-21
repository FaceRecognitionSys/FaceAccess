DO $check$
DECLARE
    owner_name name;
BEGIN
    FOREACH owner_name IN ARRAY ARRAY['faceaccess_enrollment_approval_owner', 'faceaccess_enrollment_owner']::name[] LOOP
        IF NOT EXISTS (
            SELECT FROM pg_roles WHERE rolname = owner_name
                AND NOT (rolcanlogin OR rolinherit OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
        ) THEN
            RAISE EXCEPTION 'Run the privileged initial administrator enrollment owner bootstrap before migration 0008';
        END IF;
        IF (SELECT count(*) FROM pg_auth_members
            WHERE roleid = owner_name::regrole OR member = owner_name::regrole) <> 1
           OR NOT EXISTS (
               SELECT FROM pg_auth_members WHERE roleid = owner_name::regrole
                 AND member = 'faceaccess_owner'::regrole
                 AND set_option AND NOT inherit_option AND NOT admin_option
           ) THEN
            RAISE EXCEPTION 'Unexpected initial administrator enrollment routine-owner membership';
        END IF;
    END LOOP;
END;
$check$;

GRANT USAGE ON SCHEMA faceaccess TO faceaccess_enrollment_approval_owner, faceaccess_enrollment_owner;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_enrollment_approval_owner, faceaccess_enrollment_owner;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(), faceaccess.set_tenant_context(bigint)
    TO faceaccess_enrollment_approval_owner, faceaccess_enrollment_owner;

GRANT SELECT (organization_id, is_active, deleted_at, created_at) ON faceaccess.organization
    TO faceaccess_enrollment_approval_owner, faceaccess_enrollment_owner;
GRANT SELECT (organization_id, role_id, name, is_system_role, created_at) ON faceaccess.role
    TO faceaccess_enrollment_approval_owner, faceaccess_enrollment_owner;
GRANT SELECT (organization_id, user_id, role_id, is_active, deleted_at, created_at) ON faceaccess.app_user
    TO faceaccess_enrollment_approval_owner, faceaccess_enrollment_owner;
GRANT SELECT (organization_id, audit_log_id, actor_user_id, actor_type, action, target_type,
              target_id, outcome, occurred_at, request_id, metadata) ON faceaccess.audit_log
    TO faceaccess_enrollment_approval_owner, faceaccess_enrollment_owner;
GRANT INSERT (organization_id, actor_type, action, target_type, target_id, outcome, occurred_at, request_id, metadata)
    ON faceaccess.audit_log TO faceaccess_enrollment_approval_owner, faceaccess_enrollment_owner;

-- The approval owner has no access to credentials. The enrollment owner may
-- check whether any credential has ever existed without reading its verifier.
GRANT SELECT (organization_id, user_id), INSERT (organization_id, user_id, credential_type, secret_hash)
    ON faceaccess.user_credential TO faceaccess_enrollment_owner;

CREATE POLICY initial_enrollment_select ON faceaccess.organization FOR SELECT
    TO faceaccess_enrollment_approval_owner, faceaccess_enrollment_owner
    USING (is_active AND deleted_at IS NULL);
CREATE POLICY initial_enrollment_select ON faceaccess.role FOR SELECT
    TO faceaccess_enrollment_approval_owner, faceaccess_enrollment_owner
    USING (is_system_role AND name = 'Administrator');
CREATE POLICY initial_enrollment_select ON faceaccess.app_user FOR SELECT
    TO faceaccess_enrollment_approval_owner, faceaccess_enrollment_owner USING (true);
CREATE POLICY initial_enrollment_select ON faceaccess.audit_log FOR SELECT
    TO faceaccess_enrollment_approval_owner, faceaccess_enrollment_owner
    USING (actor_type = 'SYSTEM' AND outcome = 'SUCCESS' AND action IN (
        'organization_provisioned', 'initial_admin_enrollment_authorized', 'initial_admin_password_enrolled'));
CREATE POLICY initial_enrollment_approval_insert ON faceaccess.audit_log FOR INSERT
    TO faceaccess_enrollment_approval_owner
    WITH CHECK (actor_type = 'SYSTEM' AND outcome = 'SUCCESS'
        AND action = 'initial_admin_enrollment_authorized' AND target_type = 'app_user'
        AND target_id IS NOT NULL AND request_id IS NOT NULL AND actor_user_id IS NULL);
CREATE POLICY initial_enrollment_success_insert ON faceaccess.audit_log FOR INSERT
    TO faceaccess_enrollment_owner
    WITH CHECK (actor_type = 'SYSTEM' AND outcome = 'SUCCESS'
        AND action = 'initial_admin_password_enrolled' AND target_type = 'app_user'
        AND target_id IS NOT NULL AND request_id IS NOT NULL AND actor_user_id IS NULL);
CREATE POLICY initial_enrollment_credential_select ON faceaccess.user_credential FOR SELECT
    TO faceaccess_enrollment_owner USING (true);
CREATE POLICY initial_enrollment_credential_insert ON faceaccess.user_credential FOR INSERT
    TO faceaccess_enrollment_owner WITH CHECK (credential_type = 'PASSWORD' AND revoked_at IS NULL);

-- Reserve these evidence actions even when later business routines receive
-- audit append privileges. Lifecycle release of this evidence needs review.
CREATE POLICY onboarding_evidence_insert ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (
        CASE action
            WHEN 'organization_provisioned' THEN current_user = 'faceaccess_provisioning_owner'
            WHEN 'initial_admin_enrollment_authorized' THEN current_user = 'faceaccess_enrollment_approval_owner'
            WHEN 'initial_admin_password_enrolled' THEN current_user = 'faceaccess_enrollment_owner'
            ELSE true
        END
    );
CREATE POLICY onboarding_evidence_update ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (action NOT IN ('organization_provisioned', 'initial_admin_enrollment_authorized', 'initial_admin_password_enrolled'))
    WITH CHECK (action NOT IN ('organization_provisioned', 'initial_admin_enrollment_authorized', 'initial_admin_password_enrolled'));
CREATE POLICY onboarding_evidence_delete ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (action NOT IN ('organization_provisioned', 'initial_admin_enrollment_authorized', 'initial_admin_password_enrolled'));

CREATE UNIQUE INDEX audit_log_initial_enrollment_approval_request_idx
    ON faceaccess.audit_log (request_id) WHERE action = 'initial_admin_enrollment_authorized';
CREATE UNIQUE INDEX audit_log_initial_admin_enrolled_idx
    ON faceaccess.audit_log (organization_id) WHERE action = 'initial_admin_password_enrolled';
CREATE INDEX audit_log_initial_enrollment_latest_idx
    ON faceaccess.audit_log (organization_id, target_id, audit_log_id DESC)
    WHERE action = 'initial_admin_enrollment_authorized';

-- Called only by the two enrollment definers; their own column ACLs and RLS
-- apply. Candidate IDs never grant tenant authority on their own.
CREATE FUNCTION faceaccess.prepare_initial_admin_enrollment(
    p_organization_id bigint, p_user_id bigint, p_provisioning_request_id uuid
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $prepare$
BEGIN
    IF p_organization_id IS NULL OR p_organization_id <= 0
       OR p_user_id IS NULL OR p_user_id <= 0 OR p_provisioning_request_id IS NULL
       OR faceaccess.current_tenant_id() IS NOT NULL
       OR current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'Initial enrollment requires valid identifiers and a fresh READ COMMITTED transaction'
            USING ERRCODE = '22023';
    END IF;

    -- Reserve the one-bigint advisory key space for tenant authorization.
    -- All future security-sensitive writers must acquire the same lock.
    PERFORM pg_advisory_xact_lock(p_organization_id);
    PERFORM faceaccess.set_tenant_context(p_organization_id);

    -- 0008 binds the initial user explicitly in new provisioning receipts.
    -- For an existing 0007 receipt, the sole first user, protected role,
    -- organization and audit must share the original transaction timestamp.
    IF (SELECT count(*)
        FROM faceaccess.organization o
        JOIN faceaccess.app_user u USING (organization_id)
        JOIN faceaccess.role r ON r.organization_id = u.organization_id AND r.role_id = u.role_id
        JOIN faceaccess.audit_log a ON a.organization_id = o.organization_id
        WHERE o.organization_id = p_organization_id AND u.user_id = p_user_id
          AND o.is_active AND o.deleted_at IS NULL AND NOT u.is_active AND u.deleted_at IS NULL
          AND r.is_system_role AND r.name = 'Administrator'
          AND a.action = 'organization_provisioned' AND a.target_type = 'organization'
          AND a.target_id = o.organization_id AND a.actor_type = 'SYSTEM' AND a.actor_user_id IS NULL
          AND a.outcome = 'SUCCESS' AND a.request_id = p_provisioning_request_id
          AND a.occurred_at = o.created_at AND a.occurred_at = u.created_at AND a.occurred_at = r.created_at
          AND (NOT (a.metadata ? 'administrator_user_id')
               OR a.metadata->'administrator_user_id' = to_jsonb(p_user_id))) <> 1
       OR EXISTS (SELECT FROM faceaccess.app_user WHERE organization_id = p_organization_id AND user_id <> p_user_id)
       OR EXISTS (SELECT FROM faceaccess.audit_log WHERE organization_id = p_organization_id
                   AND action = 'initial_admin_password_enrolled') THEN
        RAISE EXCEPTION 'Initial administrator enrollment is not authorized' USING ERRCODE = '42501';
    END IF;
END;
$prepare$;

REVOKE ALL ON FUNCTION faceaccess.prepare_initial_admin_enrollment(bigint, bigint, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess.prepare_initial_admin_enrollment(bigint, bigint, uuid)
    TO faceaccess_enrollment_approval_owner, faceaccess_enrollment_owner;

CREATE FUNCTION faceaccess_api.authorize_initial_admin_enrollment(
    p_organization_id bigint, p_user_id bigint, p_provisioning_request_id uuid, p_approval_id uuid
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET row_security = on
SET lock_timeout = '5s'
AS $authorize$
BEGIN
    IF p_approval_id IS NULL OR p_approval_id = p_provisioning_request_id THEN
        RAISE EXCEPTION 'A distinct enrollment approval ID is required' USING ERRCODE = '22023';
    END IF;
    PERFORM faceaccess.prepare_initial_admin_enrollment(p_organization_id, p_user_id, p_provisioning_request_id);

    INSERT INTO faceaccess.audit_log
        (organization_id, actor_type, action, target_type, target_id, outcome, occurred_at, request_id, metadata)
    VALUES (p_organization_id, 'SYSTEM', 'initial_admin_enrollment_authorized', 'app_user', p_user_id,
        'SUCCESS', clock_timestamp(), p_approval_id,
        jsonb_build_object('database_principal', session_user, 'provisioning_request_id', p_provisioning_request_id));
END;
$authorize$;

CREATE FUNCTION faceaccess_api.enroll_initial_admin_password(
    p_organization_id bigint, p_user_id bigint, p_provisioning_request_id uuid,
    p_approval_id uuid, p_password_hash text
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET row_security = on
SET lock_timeout = '5s'
AS $enroll$
DECLARE
    approval_id uuid;
    approval_time timestamptz;
    approval_provisioning_request text;
    hash_parameters text[];
BEGIN
    PERFORM faceaccess.prepare_initial_admin_enrollment(p_organization_id, p_user_id, p_provisioning_request_id);
    SELECT request_id, occurred_at, metadata->>'provisioning_request_id'
      INTO approval_id, approval_time, approval_provisioning_request
    FROM faceaccess.audit_log
    WHERE organization_id = p_organization_id AND target_id = p_user_id
      AND action = 'initial_admin_enrollment_authorized' AND target_type = 'app_user'
      AND actor_user_id IS NULL
    ORDER BY audit_log_id DESC LIMIT 1;

    IF p_approval_id IS NULL OR approval_id IS DISTINCT FROM p_approval_id
       OR approval_provisioning_request IS DISTINCT FROM p_provisioning_request_id::text
       OR clock_timestamp() >= approval_time + interval '10 minutes'
       OR approval_time > clock_timestamp()
       OR EXISTS (SELECT FROM faceaccess.user_credential
                  WHERE organization_id = p_organization_id AND user_id = p_user_id) THEN
        RAISE EXCEPTION 'Initial administrator enrollment is not authorized' USING ERRCODE = '42501';
    END IF;

    -- Accept the canonical Argon2id v19 PHC envelope from the trusted auth
    -- service. 16-byte salt and 32-byte hash, unpadded canonical base64.
    -- Settings are bounded to avoid unsafe verification costs.
    IF p_password_hash IS NULL OR octet_length(p_password_hash) > 160 THEN
        RAISE EXCEPTION 'Invalid Argon2id password hash envelope' USING ERRCODE = '22023';
    END IF;
    hash_parameters := regexp_match(p_password_hash,
        $phc$\A\$argon2id\$v=19\$m=([1-9][0-9]{0,6}),t=([1-9][0-9]{0,2}),p=([1-9][0-9]{0,2})\$[A-Za-z0-9+/]{21}[AQgw]\$[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]\Z$phc$);
    IF hash_parameters IS NULL
       OR hash_parameters[1]::integer NOT BETWEEN 19456 AND 262144
       OR hash_parameters[2]::integer NOT BETWEEN 2 AND 10
       OR hash_parameters[3]::integer NOT BETWEEN 1 AND 8 THEN
        RAISE EXCEPTION 'Invalid Argon2id password hash envelope' USING ERRCODE = '22023';
    END IF;

    INSERT INTO faceaccess.user_credential (organization_id, user_id, credential_type, secret_hash)
    VALUES (p_organization_id, p_user_id, 'PASSWORD', p_password_hash);

    INSERT INTO faceaccess.audit_log
        (organization_id, actor_type, action, target_type, target_id, outcome, occurred_at, request_id, metadata)
    VALUES (p_organization_id, 'SYSTEM', 'initial_admin_password_enrolled', 'app_user', p_user_id,
        'SUCCESS', clock_timestamp(), p_approval_id,
        jsonb_build_object('database_principal', session_user, 'provisioning_request_id', p_provisioning_request_id));
END;
$enroll$;

REVOKE ALL ON FUNCTION faceaccess_api.authorize_initial_admin_enrollment(bigint, bigint, uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION faceaccess_api.enroll_initial_admin_password(bigint, bigint, uuid, uuid, text) FROM PUBLIC;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_authentication;
GRANT EXECUTE ON FUNCTION faceaccess_api.authorize_initial_admin_enrollment(bigint, bigint, uuid, uuid)
    TO faceaccess_provisioning;
GRANT EXECUTE ON FUNCTION faceaccess_api.enroll_initial_admin_password(bigint, bigint, uuid, uuid, text)
    TO faceaccess_authentication;
ALTER FUNCTION faceaccess_api.authorize_initial_admin_enrollment(bigint, bigint, uuid, uuid)
    OWNER TO faceaccess_enrollment_approval_owner;
ALTER FUNCTION faceaccess_api.enroll_initial_admin_password(bigint, bigint, uuid, uuid, text)
    OWNER TO faceaccess_enrollment_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_enrollment_approval_owner, faceaccess_enrollment_owner;

-- The earlier routine is replaced in this version; 0007 remains immutable.
-- Bind future provisioning receipts explicitly to the returned administrator.
GRANT USAGE, CREATE ON SCHEMA faceaccess_api TO faceaccess_provisioning_owner;
SET LOCAL ROLE faceaccess_provisioning_owner;
CREATE OR REPLACE FUNCTION faceaccess_api.provision_organization(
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
            'SUCCESS', p_request_id, jsonb_build_object('database_principal', session_user, 'administrator_user_id', new_admin_id));

    RETURN QUERY SELECT new_organization_id, new_admin_id;
END;
$provision$;
SET LOCAL ROLE faceaccess_owner;
REVOKE USAGE, CREATE ON SCHEMA faceaccess_api FROM faceaccess_provisioning_owner;
