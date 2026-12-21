CREATE TABLE faceaccess.organization (
    organization_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name varchar(100) NOT NULL,
    slug varchar(100) NOT NULL UNIQUE,
    address varchar(255) NOT NULL,
    is_active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    CONSTRAINT organization_slug_normalized
        CHECK (slug = lower(btrim(slug)) AND slug ~ '[^[:space:]]'),
    CONSTRAINT organization_deleted_inactive CHECK (deleted_at IS NULL OR NOT is_active)
);

CREATE TABLE faceaccess.role (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    role_id bigint GENERATED ALWAYS AS IDENTITY,
    name varchar(50) NOT NULL,
    description varchar(255),
    is_system_role boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (organization_id, role_id),
    UNIQUE (organization_id, name)
);

CREATE TABLE faceaccess.role_capability (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    role_id bigint NOT NULL,
    capability_code varchar(80) NOT NULL,
    PRIMARY KEY (organization_id, role_id, capability_code),
    CONSTRAINT role_capability_role_fk FOREIGN KEY (organization_id, role_id)
        REFERENCES faceaccess.role (organization_id, role_id) ON DELETE CASCADE,
    CONSTRAINT role_capability_code_normalized
        CHECK (capability_code = lower(btrim(capability_code)) AND capability_code ~ '[^[:space:]]')
);

CREATE TABLE faceaccess.app_user (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    user_id bigint GENERATED ALWAYS AS IDENTITY,
    role_id bigint NOT NULL,
    first_name varchar(100) NOT NULL,
    last_name varchar(100) NOT NULL,
    username varchar(100) NOT NULL,
    email_encrypted bytea,
    email_verified_at timestamptz,
    phone_encrypted bytea,
    phone_verified_at timestamptz,
    is_active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    PRIMARY KEY (organization_id, user_id),
    UNIQUE (organization_id, username),
    CONSTRAINT app_user_role_fk FOREIGN KEY (organization_id, role_id)
        REFERENCES faceaccess.role (organization_id, role_id) ON DELETE RESTRICT,
    CONSTRAINT app_user_username_normalized
        CHECK (username = lower(btrim(username)) AND username ~ '[^[:space:]]'),
    CONSTRAINT app_user_email_verification CHECK (email_verified_at IS NULL OR email_encrypted IS NOT NULL),
    CONSTRAINT app_user_phone_verification CHECK (phone_verified_at IS NULL OR phone_encrypted IS NOT NULL),
    CONSTRAINT app_user_deleted_inactive CHECK (deleted_at IS NULL OR NOT is_active)
);

CREATE TABLE faceaccess.user_credential (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    credential_id bigint GENERATED ALWAYS AS IDENTITY,
    user_id bigint NOT NULL,
    credential_type varchar(20) NOT NULL,
    secret_hash text,
    mfa_secret_encrypted bytea,
    mfa_key_ref text,
    mfa_last_counter bigint,
    mfa_enrolled_at timestamptz,
    failed_attempts integer NOT NULL DEFAULT 0,
    locked_until timestamptz,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at timestamptz,
    expires_at timestamptz,
    revoked_at timestamptz,
    PRIMARY KEY (organization_id, credential_id),
    CONSTRAINT user_credential_user_fk FOREIGN KEY (organization_id, user_id)
        REFERENCES faceaccess.app_user (organization_id, user_id) ON DELETE CASCADE,
    -- Verification of the encoded verifier, factor and replay state belongs to authentication.
    CONSTRAINT user_credential_shape CHECK ((
        CASE
            WHEN credential_type = 'TOTP' THEN
                secret_hash IS NULL AND octet_length(mfa_secret_encrypted) > 0
                AND mfa_key_ref ~ '[^[:space:]]'
            WHEN credential_type IN ('PASSWORD', 'RECOVERY_CODE') THEN
                secret_hash ~ '[^[:space:]]' AND mfa_secret_encrypted IS NULL
                AND mfa_key_ref IS NULL AND mfa_last_counter IS NULL AND mfa_enrolled_at IS NULL
            ELSE false
        END
    ) IS TRUE),
    CONSTRAINT user_credential_counters CHECK (failed_attempts >= 0 AND (mfa_last_counter IS NULL OR mfa_last_counter >= 0)),
    CONSTRAINT user_credential_dates CHECK (
        (expires_at IS NULL OR expires_at > created_at)
        AND (revoked_at IS NULL OR revoked_at >= created_at)
        AND (mfa_enrolled_at IS NULL OR mfa_enrolled_at >= created_at)
        AND (last_used_at IS NULL OR last_used_at >= created_at)
    )
);

CREATE TABLE faceaccess.auth_session (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    session_id bigint GENERATED ALWAYS AS IDENTITY,
    user_id bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    idle_expires_at timestamptz NOT NULL,
    authentication_method varchar(30) NOT NULL,
    mfa_verified_at timestamptz,
    revoked_at timestamptz,
    revocation_reason varchar(100),
    ip_address inet,
    user_agent text,
    PRIMARY KEY (organization_id, session_id),
    CONSTRAINT auth_session_user_fk FOREIGN KEY (organization_id, user_id)
        REFERENCES faceaccess.app_user (organization_id, user_id) ON DELETE CASCADE,
    CONSTRAINT auth_session_method CHECK (authentication_method = 'PASSWORD'),
    CONSTRAINT auth_session_dates CHECK (
        expires_at > created_at AND created_at <= last_seen_at
        AND last_seen_at <= idle_expires_at AND idle_expires_at <= expires_at
        AND (mfa_verified_at IS NULL OR mfa_verified_at >= created_at)
        AND (revoked_at IS NULL OR revoked_at >= created_at)
    ),
    CONSTRAINT auth_session_revocation_reason CHECK (revocation_reason IS NULL OR revoked_at IS NOT NULL)
);

CREATE TABLE faceaccess.auth_refresh_token (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    refresh_token_id bigint GENERATED ALWAYS AS IDENTITY,
    session_id bigint NOT NULL,
    token_hash bytea NOT NULL UNIQUE,
    issued_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    revoked_at timestamptz,
    PRIMARY KEY (organization_id, refresh_token_id),
    CONSTRAINT refresh_token_session_fk FOREIGN KEY (organization_id, session_id)
        REFERENCES faceaccess.auth_session (organization_id, session_id) ON DELETE CASCADE,
    CONSTRAINT refresh_token_hash_length CHECK (octet_length(token_hash) = 32),
    CONSTRAINT refresh_token_dates CHECK (
        expires_at > issued_at
        AND (consumed_at IS NULL OR consumed_at >= issued_at)
        AND (revoked_at IS NULL OR revoked_at >= issued_at)
    )
);

CREATE INDEX app_user_tenant_name_idx ON faceaccess.app_user (organization_id, last_name, first_name);
CREATE INDEX app_user_tenant_role_idx ON faceaccess.app_user (organization_id, role_id);
CREATE INDEX user_credential_tenant_user_idx ON faceaccess.user_credential (organization_id, user_id);
CREATE INDEX auth_session_tenant_user_expiry_idx ON faceaccess.auth_session (organization_id, user_id, expires_at);
CREATE INDEX auth_refresh_token_tenant_session_idx ON faceaccess.auth_refresh_token (organization_id, session_id);
CREATE UNIQUE INDEX user_credential_one_unrevoked_factor_idx
    ON faceaccess.user_credential (organization_id, user_id, credential_type)
    WHERE revoked_at IS NULL AND credential_type IN ('PASSWORD', 'TOTP');
CREATE UNIQUE INDEX auth_refresh_token_one_current_idx
    ON faceaccess.auth_refresh_token (organization_id, session_id)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;

-- FK NO ACTION covers referenced keys. Also protect keys that have no dependents.
CREATE FUNCTION faceaccess.reject_identity_change()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $immutable$
BEGIN
    RAISE EXCEPTION 'Ownership and identity are immutable on %', TG_TABLE_NAME
        USING ERRCODE = 'check_violation', CONSTRAINT = 'immutable_identity';
END;
$immutable$;

CREATE TRIGGER organization_immutable_identity BEFORE UPDATE ON faceaccess.organization
    FOR EACH ROW WHEN (OLD.organization_id IS DISTINCT FROM NEW.organization_id)
    EXECUTE FUNCTION faceaccess.reject_identity_change();
CREATE TRIGGER role_immutable_identity BEFORE UPDATE ON faceaccess.role
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.role_id) IS DISTINCT FROM (NEW.organization_id, NEW.role_id))
    EXECUTE FUNCTION faceaccess.reject_identity_change();
CREATE TRIGGER role_capability_immutable_identity BEFORE UPDATE ON faceaccess.role_capability
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.role_id, OLD.capability_code)
        IS DISTINCT FROM (NEW.organization_id, NEW.role_id, NEW.capability_code))
    EXECUTE FUNCTION faceaccess.reject_identity_change();
CREATE TRIGGER app_user_immutable_identity BEFORE UPDATE ON faceaccess.app_user
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.user_id) IS DISTINCT FROM (NEW.organization_id, NEW.user_id))
    EXECUTE FUNCTION faceaccess.reject_identity_change();
CREATE TRIGGER user_credential_immutable_identity BEFORE UPDATE ON faceaccess.user_credential
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.credential_id, OLD.user_id)
        IS DISTINCT FROM (NEW.organization_id, NEW.credential_id, NEW.user_id))
    EXECUTE FUNCTION faceaccess.reject_identity_change();
CREATE TRIGGER auth_session_immutable_identity BEFORE UPDATE ON faceaccess.auth_session
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.session_id, OLD.user_id)
        IS DISTINCT FROM (NEW.organization_id, NEW.session_id, NEW.user_id))
    EXECUTE FUNCTION faceaccess.reject_identity_change();
CREATE TRIGGER auth_refresh_token_immutable_identity BEFORE UPDATE ON faceaccess.auth_refresh_token
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.refresh_token_id, OLD.session_id)
        IS DISTINCT FROM (NEW.organization_id, NEW.refresh_token_id, NEW.session_id))
    EXECUTE FUNCTION faceaccess.reject_identity_change();

-- The bootstrap grants no service schema access. Keep these objects private
-- until 0006 introduces FORCE RLS and the reviewed routine allowlist.
REVOKE ALL ON TABLE faceaccess.organization, faceaccess.role, faceaccess.role_capability,
    faceaccess.app_user, faceaccess.user_credential, faceaccess.auth_session, faceaccess.auth_refresh_token
    FROM PUBLIC, faceaccess_runtime, faceaccess_authentication, faceaccess_provisioning,
    faceaccess_notification, faceaccess_retention;
REVOKE ALL ON SEQUENCE faceaccess.organization_organization_id_seq, faceaccess.role_role_id_seq,
    faceaccess.app_user_user_id_seq, faceaccess.user_credential_credential_id_seq,
    faceaccess.auth_session_session_id_seq, faceaccess.auth_refresh_token_refresh_token_id_seq
    FROM PUBLIC, faceaccess_runtime, faceaccess_authentication, faceaccess_provisioning,
    faceaccess_notification, faceaccess_retention;
REVOKE ALL ON FUNCTION faceaccess.reject_identity_change()
    FROM PUBLIC, faceaccess_runtime, faceaccess_authentication, faceaccess_provisioning,
    faceaccess_notification, faceaccess_retention;
