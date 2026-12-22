-- Activation-only increment. The historical 0001–0008 migrations are immutable.
DO $preflight$
DECLARE
    principal name;
    is_owner boolean;
BEGIN
    IF NOT EXISTS (SELECT FROM pg_namespace WHERE nspname = 'faceaccess_auth_internal'
        AND nspowner = 'faceaccess_owner'::regrole) THEN
        RAISE EXCEPTION 'Activation requires the isolated bootstrap namespace';
    END IF;
    FOREACH principal IN ARRAY ARRAY['faceaccess_activation_approval_owner',
        'faceaccess_activation_password_lookup_owner',
        'faceaccess_activation_password_result_owner',
        'faceaccess_activation_totp_owner',
        'faceaccess_activation_finalize_owner',
        'faceaccess_activation_eligibility_owner',
        'faceaccess_activation_approval',
        'faceaccess_admin_password_verifier',
        'faceaccess_admin_mfa_verifier']::name[] LOOP
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = principal
            AND NOT (rolcanlogin OR rolinherit OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)) THEN
            RAISE EXCEPTION 'Run the isolated activation role bootstrap before 0009';
        END IF;
        is_owner := principal IN ('faceaccess_activation_approval_owner',
            'faceaccess_activation_password_lookup_owner',
            'faceaccess_activation_password_result_owner',
            'faceaccess_activation_totp_owner',
            'faceaccess_activation_finalize_owner',
            'faceaccess_activation_eligibility_owner');
        IF (SELECT count(*) FROM pg_auth_members WHERE roleid = principal::regrole OR member = principal::regrole)
                <> (CASE WHEN is_owner THEN 1 ELSE 0 END)
           OR (is_owner AND NOT EXISTS (
                SELECT FROM pg_auth_members WHERE roleid = principal::regrole AND member = 'faceaccess_owner'::regrole
                    AND set_option AND NOT inherit_option AND NOT admin_option)) THEN
            RAISE EXCEPTION 'Unexpected activation role membership';
        END IF;
    END LOOP;
END;
$preflight$;

-- Constraint validation checks all physical rows even under FORCE RLS.
ALTER TABLE faceaccess.user_credential ADD CONSTRAINT activation_no_legacy_totp CHECK (credential_type <> 'TOTP');
ALTER TABLE faceaccess.user_credential DROP CONSTRAINT activation_no_legacy_totp;
ALTER TABLE faceaccess.user_credential
    ADD COLUMN mfa_factor_id uuid,
    ADD CONSTRAINT credential_same_subject_key UNIQUE (organization_id, user_id, credential_id),
    ADD CONSTRAINT activation_totp_shape CHECK ((
        CASE WHEN credential_type = 'TOTP' THEN
            mfa_factor_id IS NOT NULL AND octet_length(mfa_secret_encrypted) BETWEEN 55 AND 4150
            AND octet_length(mfa_key_ref) BETWEEN 1 AND 256
            AND (mfa_enrolled_at IS NULL) = (mfa_last_counter IS NULL)
            AND (mfa_enrolled_at IS NOT NULL OR revoked_at IS NOT NULL OR expires_at IS NOT NULL)
            AND (mfa_enrolled_at IS NULL OR (last_used_at IS NOT NULL AND last_used_at >= mfa_enrolled_at))
        ELSE mfa_factor_id IS NULL END
    ) IS TRUE);
CREATE UNIQUE INDEX credential_totp_factor_uuid_idx
    ON faceaccess.user_credential (organization_id, mfa_factor_id) WHERE credential_type = 'TOTP';

CREATE TABLE faceaccess_auth_internal.initial_admin_activation_flow (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    flow_id uuid NOT NULL UNIQUE,
    user_id bigint NOT NULL,
    role_id bigint NOT NULL,
    provisioning_audit_id bigint NOT NULL,
    password_enrollment_audit_id bigint NOT NULL,
    password_credential_id bigint NOT NULL,
    binding_mode varchar(10) NOT NULL,
    password_input_profile varchar(16) NOT NULL,
    legacy_provenance_ref uuid,
    identity_evidence_ref uuid NOT NULL,
    proofing_operator_ref uuid NOT NULL,
    approving_operator_ref uuid NOT NULL,
    state varchar(24) NOT NULL DEFAULT 'CHALLENGE_PENDING',
    version bigint NOT NULL DEFAULT 0,
    challenge_digest bytea,
    handle_digest bytea,
    factor_credential_id bigint,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    identity_verified_at timestamptz,
    password_verified_at timestamptz,
    password_valid_until timestamptz,
    challenge_attempts integer NOT NULL DEFAULT 0,
    password_attempts integer NOT NULL DEFAULT 0,
    totp_attempts integer NOT NULL DEFAULT 0,
    claim_id uuid,
    claim_kind varchar(16),
    claim_expires_at timestamptz,
    closed_at timestamptz,
    close_reason varchar(24),
    PRIMARY KEY (organization_id, flow_id),
    FOREIGN KEY (organization_id, user_id) REFERENCES faceaccess.app_user ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, role_id) REFERENCES faceaccess.role ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, provisioning_audit_id) REFERENCES faceaccess.audit_log ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, password_enrollment_audit_id) REFERENCES faceaccess.audit_log ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, user_id, password_credential_id)
        REFERENCES faceaccess.user_credential (organization_id, user_id, credential_id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, user_id, factor_credential_id)
        REFERENCES faceaccess.user_credential (organization_id, user_id, credential_id) ON DELETE RESTRICT,
    CHECK (organization_id > 0 AND factor_credential_id IS DISTINCT FROM password_credential_id),
    CHECK (binding_mode IN ('RECEIPT', 'LEGACY') AND (legacy_provenance_ref IS NULL) = (binding_mode = 'RECEIPT')
        AND password_input_profile IN ('UTF8_NFC_V1', 'UTF8_EXACT_V1')
        AND (binding_mode <> 'RECEIPT' OR password_input_profile = 'UTF8_NFC_V1')
        AND proofing_operator_ref <> approving_operator_ref),
    CHECK (version >= 0 AND challenge_attempts BETWEEN 0 AND 5
        AND password_attempts BETWEEN 0 AND 5 AND totp_attempts BETWEEN 0 AND 5),
    CHECK ((challenge_digest IS NULL OR octet_length(challenge_digest) = 32)
        AND (handle_digest IS NULL OR octet_length(handle_digest) = 32)),
    CHECK ((expires_at > created_at
        AND (identity_verified_at IS NULL OR identity_verified_at >= created_at AND identity_verified_at < expires_at)
        AND (password_verified_at IS NULL) = (password_valid_until IS NULL)
        AND (password_verified_at IS NULL OR identity_verified_at IS NOT NULL
             AND password_verified_at >= identity_verified_at AND password_verified_at < password_valid_until
             AND password_valid_until <= expires_at)
        AND (factor_credential_id IS NULL OR password_verified_at IS NOT NULL)
        AND (closed_at IS NULL OR closed_at >= created_at)
        AND (claim_id IS NULL AND claim_kind IS NULL AND claim_expires_at IS NULL
            OR claim_id IS NOT NULL AND claim_kind IS NOT NULL AND claim_expires_at IS NOT NULL
            AND claim_expires_at > created_at AND claim_expires_at <= expires_at
            AND CASE claim_kind WHEN 'PASSWORD' THEN state = 'PASSWORD_PENDING'
                 WHEN 'TOTP_SETUP' THEN state = 'PASSWORD_VERIFIED' AND claim_expires_at <= password_valid_until
                 WHEN 'TOTP_VERIFY' THEN state = 'TOTP_PENDING' AND claim_expires_at <= password_valid_until
                 ELSE false END)) IS TRUE),
    CHECK ((CASE state
        WHEN 'CHALLENGE_PENDING' THEN challenge_digest IS NOT NULL AND handle_digest IS NULL
            AND identity_verified_at IS NULL AND claim_id IS NULL AND closed_at IS NULL AND close_reason IS NULL
        WHEN 'PASSWORD_PENDING' THEN challenge_digest IS NULL AND handle_digest IS NOT NULL
            AND identity_verified_at IS NOT NULL AND password_verified_at IS NULL AND closed_at IS NULL AND close_reason IS NULL
        WHEN 'PASSWORD_VERIFIED' THEN challenge_digest IS NULL AND handle_digest IS NOT NULL
            AND password_verified_at IS NOT NULL AND factor_credential_id IS NULL AND closed_at IS NULL AND close_reason IS NULL
        WHEN 'TOTP_PENDING' THEN challenge_digest IS NULL AND handle_digest IS NOT NULL
            AND factor_credential_id IS NOT NULL AND closed_at IS NULL AND close_reason IS NULL
        WHEN 'ACTIVATED' THEN factor_credential_id IS NOT NULL AND closed_at < password_valid_until AND close_reason = 'ACTIVATED'
        WHEN 'CANCELLED' THEN closed_at IS NOT NULL
            AND close_reason IN ('OPERATOR_CANCEL','HANDOFF_LOST','PLATFORM_HOLD','ATTEMPT_LIMIT','VERIFIER_UNAVAILABLE')
        WHEN 'EXPIRED' THEN closed_at IS NOT NULL AND close_reason IN ('DEADLINE','CLAIM_TIMEOUT')
        ELSE false END
        AND (closed_at IS NULL OR challenge_digest IS NULL AND handle_digest IS NULL AND claim_id IS NULL)) IS TRUE)
);

CREATE UNIQUE INDEX activation_one_open_flow_idx ON faceaccess_auth_internal.initial_admin_activation_flow
    (organization_id, user_id) WHERE closed_at IS NULL;
CREATE INDEX activation_user_created_idx ON faceaccess_auth_internal.initial_admin_activation_flow (organization_id, user_id, created_at);
CREATE INDEX activation_user_expires_idx ON faceaccess_auth_internal.initial_admin_activation_flow (organization_id, user_id, expires_at);
CREATE INDEX activation_state_expires_idx ON faceaccess_auth_internal.initial_admin_activation_flow (organization_id, state, expires_at);
CREATE INDEX activation_role_idx ON faceaccess_auth_internal.initial_admin_activation_flow (organization_id, role_id);
CREATE INDEX activation_prov_audit_idx ON faceaccess_auth_internal.initial_admin_activation_flow (organization_id, provisioning_audit_id);
CREATE INDEX activation_enroll_audit_idx ON faceaccess_auth_internal.initial_admin_activation_flow (organization_id, password_enrollment_audit_id);
CREATE INDEX activation_password_idx ON faceaccess_auth_internal.initial_admin_activation_flow (organization_id, user_id, password_credential_id);
CREATE INDEX activation_factor_idx ON faceaccess_auth_internal.initial_admin_activation_flow (organization_id, user_id, factor_credential_id);
ALTER TABLE faceaccess_auth_internal.initial_admin_activation_flow ENABLE ROW LEVEL SECURITY;
ALTER TABLE faceaccess_auth_internal.initial_admin_activation_flow FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON faceaccess_auth_internal.initial_admin_activation_flow AS RESTRICTIVE FOR ALL TO PUBLIC
    USING (organization_id = (SELECT faceaccess.current_tenant_id()))
    WITH CHECK (organization_id = (SELECT faceaccess.current_tenant_id()));

CREATE FUNCTION faceaccess_auth_internal.guard_activation_credential()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $body$
BEGIN
    IF (OLD.credential_type, OLD.created_at, OLD.secret_hash, OLD.mfa_factor_id, OLD.mfa_secret_encrypted, OLD.mfa_key_ref)
        IS DISTINCT FROM
       (NEW.credential_type, NEW.created_at, NEW.secret_hash, NEW.mfa_factor_id, NEW.mfa_secret_encrypted, NEW.mfa_key_ref)
       OR OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
       OR OLD.last_used_at IS NOT NULL AND (NEW.last_used_at IS NULL OR NEW.last_used_at < OLD.last_used_at)
       OR OLD.mfa_enrolled_at IS NOT NULL AND NEW.mfa_enrolled_at IS DISTINCT FROM OLD.mfa_enrolled_at
       OR OLD.mfa_last_counter IS NOT NULL AND (NEW.mfa_last_counter IS NULL OR NEW.mfa_last_counter < OLD.mfa_last_counter)
       OR NEW.mfa_enrolled_at IS DISTINCT FROM OLD.mfa_enrolled_at
          AND (current_user <> 'faceaccess_activation_finalize_owner' OR OLD.revoked_at IS NOT NULL)
       OR NEW.mfa_last_counter IS DISTINCT FROM OLD.mfa_last_counter
          AND current_user <> 'faceaccess_activation_finalize_owner' THEN
        RAISE EXCEPTION 'Invalid credential transition' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$body$;
CREATE TRIGGER activation_credential_guard BEFORE UPDATE ON faceaccess.user_credential
    FOR EACH ROW EXECUTE FUNCTION faceaccess_auth_internal.guard_activation_credential();

CREATE FUNCTION faceaccess_auth_internal.guard_activation_flow()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $body$
BEGIN
    IF OLD.closed_at IS NOT NULL OR NEW.version <> OLD.version + 1
       OR (OLD.organization_id, OLD.flow_id, OLD.user_id, OLD.role_id, OLD.provisioning_audit_id,
           OLD.password_enrollment_audit_id, OLD.password_credential_id, OLD.binding_mode, OLD.password_input_profile,
           OLD.legacy_provenance_ref, OLD.identity_evidence_ref, OLD.proofing_operator_ref, OLD.approving_operator_ref,
           OLD.created_at, OLD.expires_at) IS DISTINCT FROM
          (NEW.organization_id, NEW.flow_id, NEW.user_id, NEW.role_id, NEW.provisioning_audit_id,
           NEW.password_enrollment_audit_id, NEW.password_credential_id, NEW.binding_mode, NEW.password_input_profile,
           NEW.legacy_provenance_ref, NEW.identity_evidence_ref, NEW.proofing_operator_ref, NEW.approving_operator_ref,
           NEW.created_at, NEW.expires_at)
       OR (NEW.state <> OLD.state AND NEW.state NOT IN ('CANCELLED','EXPIRED') AND NOT (
              (OLD.state, NEW.state) IN (('CHALLENGE_PENDING','PASSWORD_PENDING'), ('PASSWORD_PENDING','PASSWORD_VERIFIED'),
                                        ('PASSWORD_VERIFIED','TOTP_PENDING'), ('TOTP_PENDING','ACTIVATED'))))
       OR OLD.identity_verified_at IS NOT NULL AND NEW.identity_verified_at IS DISTINCT FROM OLD.identity_verified_at
       OR OLD.password_verified_at IS NOT NULL AND (NEW.password_verified_at, NEW.password_valid_until)
            IS DISTINCT FROM (OLD.password_verified_at, OLD.password_valid_until)
       OR OLD.factor_credential_id IS NOT NULL AND NEW.factor_credential_id IS DISTINCT FROM OLD.factor_credential_id
       OR NEW.challenge_attempts - OLD.challenge_attempts NOT BETWEEN 0 AND 1
       OR NEW.password_attempts - OLD.password_attempts NOT BETWEEN 0 AND 1
       OR NEW.totp_attempts - OLD.totp_attempts NOT BETWEEN 0 AND 1
       OR (NEW.challenge_attempts <> OLD.challenge_attempts AND OLD.state <> 'CHALLENGE_PENDING')
       OR (NEW.password_attempts <> OLD.password_attempts AND (NEW.claim_kind = 'PASSWORD') IS NOT TRUE)
       OR (NEW.totp_attempts <> OLD.totp_attempts AND (NEW.claim_kind = 'TOTP_VERIFY') IS NOT TRUE)
       OR (OLD.claim_id IS NOT NULL AND NEW.claim_id IS NOT NULL AND
           (OLD.claim_id, OLD.claim_kind, OLD.claim_expires_at) IS DISTINCT FROM
           (NEW.claim_id, NEW.claim_kind, NEW.claim_expires_at))
       OR (NEW.challenge_digest IS DISTINCT FROM OLD.challenge_digest AND NEW.challenge_digest IS NOT NULL)
       OR (NEW.handle_digest IS DISTINCT FROM OLD.handle_digest AND NEW.handle_digest IS NOT NULL
           AND (OLD.state, NEW.state) NOT IN (('CHALLENGE_PENDING','PASSWORD_PENDING'), ('PASSWORD_PENDING','PASSWORD_VERIFIED')))
       OR (OLD.identity_verified_at IS NULL AND NEW.identity_verified_at IS NOT NULL
           AND NOT (OLD.state = 'CHALLENGE_PENDING' AND NEW.state = 'PASSWORD_PENDING'))
       OR (OLD.password_verified_at IS NULL AND NEW.password_verified_at IS NOT NULL
           AND NOT (OLD.state = 'PASSWORD_PENDING' AND NEW.state = 'PASSWORD_VERIFIED'))
       OR (OLD.factor_credential_id IS NULL AND NEW.factor_credential_id IS NOT NULL
           AND NOT (OLD.state = 'PASSWORD_VERIFIED' AND NEW.state = 'TOTP_PENDING')) THEN
        RAISE EXCEPTION 'Invalid activation flow transition' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$body$;
CREATE TRIGGER activation_flow_guard BEFORE UPDATE ON faceaccess_auth_internal.initial_admin_activation_flow
    FOR EACH ROW EXECUTE FUNCTION faceaccess_auth_internal.guard_activation_flow();

GRANT USAGE ON SCHEMA faceaccess, faceaccess_auth_internal TO faceaccess_activation_approval_owner,
    faceaccess_activation_password_lookup_owner,
    faceaccess_activation_password_result_owner,
    faceaccess_activation_totp_owner,
    faceaccess_activation_finalize_owner,
    faceaccess_activation_eligibility_owner;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id() TO faceaccess_activation_approval_owner,
    faceaccess_activation_password_lookup_owner,
    faceaccess_activation_password_result_owner,
    faceaccess_activation_totp_owner,
    faceaccess_activation_finalize_owner,
    faceaccess_activation_eligibility_owner;
GRANT EXECUTE ON FUNCTION faceaccess.set_tenant_context(bigint) TO faceaccess_activation_approval_owner,
    faceaccess_activation_password_lookup_owner,
    faceaccess_activation_password_result_owner,
    faceaccess_activation_totp_owner,
    faceaccess_activation_finalize_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_activation_approval, faceaccess_admin_password_verifier, faceaccess_admin_mfa_verifier;
GRANT CREATE ON SCHEMA faceaccess_auth_internal TO faceaccess_activation_eligibility_owner;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_activation_approval_owner,
    faceaccess_activation_password_lookup_owner,
    faceaccess_activation_password_result_owner,
    faceaccess_activation_totp_owner,
    faceaccess_activation_finalize_owner;

-- Validate the reserved audit metadata at the write boundary.
CREATE FUNCTION faceaccess_auth_internal.valid_activation_audit(p_action text, p_metadata jsonb)
RETURNS boolean LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $body$
DECLARE
    expected text[];
    field text;
    name text;
    kind text;
    value jsonb;
BEGIN
    expected := CASE p_action
        WHEN 'initial_admin_activation_issued' THEN ARRAY['role_id:n', 'provisioning_audit_id:n', 'password_enrollment_audit_id:n', 'password_credential_id:n', 'binding_mode:s', 'password_input_profile:s', 'legacy_provenance_ref:u?', 'identity_evidence_ref:u', 'proofing_operator_ref:u', 'approving_operator_ref:u', 'expires_at:t']
        WHEN 'initial_admin_activation_identity_verified' THEN ARRAY['version:i']
        WHEN 'initial_admin_activation_claimed' THEN ARRAY['version:i', 'claim_id:u', 'claim_kind:s']
        WHEN 'initial_admin_activation_password_verified' THEN ARRAY['version:i', 'claim_id:u', 'password_credential_id:n']
        WHEN 'initial_admin_activation_totp_started' THEN ARRAY['version:i', 'claim_id:u', 'factor_credential_id:n', 'mfa_factor_id:u']
        WHEN 'initial_admin_activation_failed' THEN ARRAY['version:i', 'phase:s', 'reason:s', 'claim_id:u?']
        WHEN 'initial_admin_activation_closed' THEN ARRAY['version:i', 'state:s', 'reason:s', 'operator_ref:u?', 'evidence_ref:u?']
        WHEN 'initial_admin_activation_held' THEN ARRAY['provisioning_audit_id:n', 'password_enrollment_audit_id:n', 'identity_evidence_ref:u', 'proofing_operator_ref:u', 'approving_operator_ref:u']
        WHEN 'initial_admin_activation_factor_revoked' THEN ARRAY['factor_credential_id:n', 'mfa_factor_id:u', 'reason:s']
        WHEN 'initial_admin_activated' THEN ARRAY['version:i', 'claim_id:u', 'password_credential_id:n', 'factor_credential_id:n', 'mfa_factor_id:u', 'accepted_counter:i', 'provisioning_audit_id:n', 'password_enrollment_audit_id:n']
    END;
    IF expected IS NULL THEN RETURN true; END IF;
    IF jsonb_typeof(p_metadata) IS DISTINCT FROM 'object'
       OR (SELECT count(*) FROM jsonb_object_keys(p_metadata)) <> cardinality(expected) + 1
       OR jsonb_typeof(p_metadata->'database_principal') IS DISTINCT FROM 'string'
       OR length(p_metadata->>'database_principal') NOT BETWEEN 1 AND 63 THEN
        RETURN false;
    END IF;
    FOREACH field IN ARRAY expected LOOP
        name := split_part(field, ':', 1);
        kind := split_part(field, ':', 2);
        value := p_metadata->name;
        IF right(kind, 1) = '?' AND value = 'null'::jsonb THEN CONTINUE; END IF;
        IF (CASE left(kind, 1)
            WHEN 'n' THEN jsonb_typeof(value) = 'number' AND value #>> '{}' ~ '^[1-9][0-9]{0,18}$' AND pg_input_is_valid(value #>> '{}', 'bigint')
            WHEN 'i' THEN jsonb_typeof(value) = 'number' AND value #>> '{}' ~ '^[0-9]{1,19}$' AND pg_input_is_valid(value #>> '{}', 'bigint')
            WHEN 's' THEN jsonb_typeof(value) = 'string' AND length(value #>> '{}') BETWEEN 1 AND 32
            WHEN 'u' THEN jsonb_typeof(value) = 'string' AND pg_input_is_valid(value #>> '{}', 'uuid')
            WHEN 't' THEN jsonb_typeof(value) = 'string' AND pg_input_is_valid(value #>> '{}', 'timestamp with time zone')
            ELSE false END) IS NOT TRUE THEN RETURN false; END IF;
    END LOOP;
    RETURN CASE p_action
        WHEN 'initial_admin_activation_issued' THEN
            p_metadata->>'binding_mode' IN ('RECEIPT', 'LEGACY')
            AND p_metadata->>'password_input_profile' IN ('UTF8_NFC_V1', 'UTF8_EXACT_V1')
            AND (p_metadata->'legacy_provenance_ref' = 'null'::jsonb) = (p_metadata->>'binding_mode' = 'RECEIPT')
            AND p_metadata->>'proofing_operator_ref' <> p_metadata->>'approving_operator_ref'
        WHEN 'initial_admin_activation_held' THEN
            p_metadata->>'proofing_operator_ref' <> p_metadata->>'approving_operator_ref'
        WHEN 'initial_admin_activation_claimed' THEN
            p_metadata->>'claim_kind' IN ('PASSWORD', 'TOTP_SETUP', 'TOTP_VERIFY')
        WHEN 'initial_admin_activation_failed' THEN
            p_metadata->>'phase' IN ('CHALLENGE', 'PASSWORD', 'TOTP_SETUP', 'TOTP_VERIFY', 'FINALIZE')
            AND p_metadata->>'reason' IN ('BAD_CHALLENGE', 'BAD_PASSWORD', 'BAD_TOTP', 'ATTEMPT_LIMIT',
                'VERIFIER_UNAVAILABLE', 'STALE_OR_INELIGIBLE', 'LOCKED')
        WHEN 'initial_admin_activation_closed' THEN
            CASE p_metadata->>'state'
                WHEN 'CANCELLED' THEN p_metadata->>'reason' IN
                    ('OPERATOR_CANCEL', 'HANDOFF_LOST', 'PLATFORM_HOLD', 'ATTEMPT_LIMIT', 'VERIFIER_UNAVAILABLE')
                WHEN 'EXPIRED' THEN p_metadata->>'reason' IN ('DEADLINE', 'CLAIM_TIMEOUT')
                ELSE false
            END
            AND ((p_metadata->>'reason' IN ('OPERATOR_CANCEL', 'HANDOFF_LOST', 'PLATFORM_HOLD')
                   AND p_metadata->>'operator_ref' IS NOT NULL AND p_metadata->>'evidence_ref' IS NOT NULL)
              OR (p_metadata->>'reason' NOT IN ('OPERATOR_CANCEL', 'HANDOFF_LOST', 'PLATFORM_HOLD')
                   AND p_metadata->>'operator_ref' IS NULL AND p_metadata->>'evidence_ref' IS NULL))
        WHEN 'initial_admin_activation_factor_revoked' THEN p_metadata->>'reason' IN
            ('OPERATOR_CANCEL', 'HANDOFF_LOST', 'PLATFORM_HOLD', 'ATTEMPT_LIMIT', 'VERIFIER_UNAVAILABLE', 'DEADLINE', 'CLAIM_TIMEOUT')
        ELSE true
    END;
END;
$body$;

ALTER TABLE faceaccess.audit_log ADD CONSTRAINT initial_activation_audit_shape CHECK ((
    action NOT IN ('initial_admin_activation_issued', 'initial_admin_activation_identity_verified', 'initial_admin_activation_claimed', 'initial_admin_activation_password_verified', 'initial_admin_activation_totp_started', 'initial_admin_activation_failed', 'initial_admin_activation_closed', 'initial_admin_activation_held', 'initial_admin_activation_factor_revoked', 'initial_admin_activated')
    OR actor_type = 'SYSTEM' AND actor_user_id IS NULL AND target_type = 'app_user'
        AND target_id > 0 AND request_id IS NOT NULL AND ip_address IS NULL
        AND CASE WHEN action = 'initial_admin_activation_failed' THEN outcome IN ('DENIED', 'FAILURE') ELSE outcome = 'SUCCESS' END
        AND faceaccess_auth_internal.valid_activation_audit(action, metadata)
) IS TRUE);
CREATE POLICY initial_activation_evidence_insert ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (CASE action
        WHEN 'initial_admin_activation_issued' THEN current_user IN ('faceaccess_activation_approval_owner')
        WHEN 'initial_admin_activation_identity_verified' THEN current_user IN ('faceaccess_activation_approval_owner')
        WHEN 'initial_admin_activation_claimed' THEN
            (current_user = 'faceaccess_activation_password_lookup_owner' AND metadata->>'claim_kind' = 'PASSWORD')
            OR (current_user = 'faceaccess_activation_totp_owner' AND metadata->>'claim_kind' IN ('TOTP_SETUP', 'TOTP_VERIFY'))
        WHEN 'initial_admin_activation_password_verified' THEN current_user IN ('faceaccess_activation_password_result_owner')
        WHEN 'initial_admin_activation_totp_started' THEN current_user IN ('faceaccess_activation_totp_owner')
        WHEN 'initial_admin_activation_failed' THEN CASE current_user
            WHEN 'faceaccess_activation_approval_owner' THEN metadata->>'phase' = 'CHALLENGE'
            WHEN 'faceaccess_activation_password_result_owner' THEN metadata->>'phase' = 'PASSWORD'
            WHEN 'faceaccess_activation_totp_owner' THEN metadata->>'phase' IN ('TOTP_SETUP', 'TOTP_VERIFY')
            WHEN 'faceaccess_activation_finalize_owner' THEN metadata->>'phase' = 'FINALIZE'
            ELSE false END
        WHEN 'initial_admin_activation_closed' THEN current_user IN ('faceaccess_activation_approval_owner', 'faceaccess_activation_password_result_owner', 'faceaccess_activation_totp_owner')
        WHEN 'initial_admin_activation_held' THEN current_user IN ('faceaccess_activation_approval_owner')
        WHEN 'initial_admin_activation_factor_revoked' THEN current_user IN ('faceaccess_activation_totp_owner')
        WHEN 'initial_admin_activated' THEN current_user IN ('faceaccess_activation_finalize_owner')
        ELSE true END);
CREATE POLICY initial_activation_evidence_update ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (action NOT IN ('initial_admin_activation_issued', 'initial_admin_activation_identity_verified', 'initial_admin_activation_claimed', 'initial_admin_activation_password_verified', 'initial_admin_activation_totp_started', 'initial_admin_activation_failed', 'initial_admin_activation_closed', 'initial_admin_activation_held', 'initial_admin_activation_factor_revoked', 'initial_admin_activated'))
    WITH CHECK (action NOT IN ('initial_admin_activation_issued', 'initial_admin_activation_identity_verified', 'initial_admin_activation_claimed', 'initial_admin_activation_password_verified', 'initial_admin_activation_totp_started', 'initial_admin_activation_failed', 'initial_admin_activation_closed', 'initial_admin_activation_held', 'initial_admin_activation_factor_revoked', 'initial_admin_activated'));
CREATE POLICY initial_activation_evidence_delete ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (action NOT IN ('initial_admin_activation_issued', 'initial_admin_activation_identity_verified', 'initial_admin_activation_claimed', 'initial_admin_activation_password_verified', 'initial_admin_activation_totp_started', 'initial_admin_activation_failed', 'initial_admin_activation_closed', 'initial_admin_activation_held', 'initial_admin_activation_factor_revoked', 'initial_admin_activated'));
CREATE POLICY activation_approval_owner__audit_insert ON faceaccess.audit_log FOR INSERT TO faceaccess_activation_approval_owner
    WITH CHECK (action IN ('initial_admin_activation_issued', 'initial_admin_activation_identity_verified', 'initial_admin_activation_failed', 'initial_admin_activation_closed', 'initial_admin_activation_held')
        AND metadata->>'database_principal' = session_user);
CREATE POLICY activation_password_lookup_owner__audit_insert ON faceaccess.audit_log FOR INSERT TO faceaccess_activation_password_lookup_owner
    WITH CHECK (action IN ('initial_admin_activation_claimed')
        AND metadata->>'database_principal' = session_user);
CREATE POLICY activation_password_result_owner__audit_insert ON faceaccess.audit_log FOR INSERT TO faceaccess_activation_password_result_owner
    WITH CHECK (action IN ('initial_admin_activation_password_verified', 'initial_admin_activation_failed', 'initial_admin_activation_closed')
        AND metadata->>'database_principal' = session_user);
CREATE POLICY activation_totp_owner__audit_insert ON faceaccess.audit_log FOR INSERT TO faceaccess_activation_totp_owner
    WITH CHECK (action IN ('initial_admin_activation_claimed', 'initial_admin_activation_totp_started', 'initial_admin_activation_failed', 'initial_admin_activation_closed', 'initial_admin_activation_factor_revoked')
        AND metadata->>'database_principal' = session_user);
CREATE POLICY activation_finalize_owner__audit_insert ON faceaccess.audit_log FOR INSERT TO faceaccess_activation_finalize_owner
    WITH CHECK (action IN ('initial_admin_activation_failed', 'initial_admin_activated')
        AND metadata->>'database_principal' = session_user);
CREATE UNIQUE INDEX audit_log_initial_activation_issued_idx ON faceaccess.audit_log (request_id)
    WHERE action = 'initial_admin_activation_issued';
CREATE UNIQUE INDEX audit_log_initial_activation_held_idx ON faceaccess.audit_log (organization_id)
    WHERE action = 'initial_admin_activation_held';
CREATE UNIQUE INDEX audit_log_initial_admin_activated_idx ON faceaccess.audit_log (organization_id)
    WHERE action = 'initial_admin_activated';
CREATE INDEX audit_log_initial_activation_subject_idx ON faceaccess.audit_log (organization_id, target_id, action, audit_log_id)
    WHERE action IN ('initial_admin_activation_issued', 'initial_admin_activation_held', 'initial_admin_activated');

GRANT INSERT (organization_id, actor_type, action, target_type, target_id, outcome, occurred_at, request_id, metadata)
    ON faceaccess.audit_log TO faceaccess_activation_approval_owner,
    faceaccess_activation_password_lookup_owner,
    faceaccess_activation_password_result_owner,
    faceaccess_activation_totp_owner,
    faceaccess_activation_finalize_owner;
-- CHECK expressions execute as the invoking writer.
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.valid_activation_audit(text, jsonb)
    TO faceaccess_activation_approval_owner,
    faceaccess_activation_password_lookup_owner,
    faceaccess_activation_password_result_owner,
    faceaccess_activation_totp_owner,
    faceaccess_activation_finalize_owner,
    faceaccess_enrollment_owner,
    faceaccess_enrollment_approval_owner,
    faceaccess_provisioning_owner;

GRANT SELECT (organization_id, is_active, deleted_at, created_at) ON faceaccess.organization TO faceaccess_activation_eligibility_owner;
GRANT SELECT (organization_id, user_id, role_id, is_active, deleted_at, created_at) ON faceaccess.app_user TO faceaccess_activation_eligibility_owner;
GRANT SELECT (organization_id, role_id, name, is_system_role, created_at) ON faceaccess.role TO faceaccess_activation_eligibility_owner;
GRANT SELECT (organization_id, role_id, capability_code) ON faceaccess.role_capability TO faceaccess_activation_eligibility_owner;
GRANT SELECT (organization_id, user_id) ON faceaccess.auth_session TO faceaccess_activation_eligibility_owner;
GRANT SELECT (organization_id, audit_log_id, actor_type, actor_user_id, action, target_type, target_id,
    outcome, occurred_at, request_id, metadata) ON faceaccess.audit_log TO faceaccess_activation_eligibility_owner;
GRANT SELECT (organization_id, user_id, credential_id, credential_type, revoked_at, expires_at,
    mfa_enrolled_at, mfa_last_counter) ON faceaccess.user_credential TO faceaccess_activation_eligibility_owner;
CREATE POLICY activation_eligibility_select ON faceaccess.organization FOR SELECT TO faceaccess_activation_eligibility_owner USING (true);
CREATE POLICY activation_eligibility_select ON faceaccess.app_user FOR SELECT TO faceaccess_activation_eligibility_owner USING (true);
CREATE POLICY activation_eligibility_select ON faceaccess.role FOR SELECT TO faceaccess_activation_eligibility_owner USING (true);
CREATE POLICY activation_eligibility_select ON faceaccess.role_capability FOR SELECT TO faceaccess_activation_eligibility_owner USING (true);
CREATE POLICY activation_eligibility_select ON faceaccess.auth_session FOR SELECT TO faceaccess_activation_eligibility_owner USING (true);
CREATE POLICY activation_eligibility_select ON faceaccess.user_credential FOR SELECT TO faceaccess_activation_eligibility_owner
    USING (credential_type IN ('PASSWORD', 'TOTP', 'RECOVERY_CODE'));
CREATE POLICY activation_eligibility_select ON faceaccess.audit_log FOR SELECT TO faceaccess_activation_eligibility_owner
    USING (action IN ('organization_provisioned', 'initial_admin_enrollment_authorized', 'initial_admin_password_enrolled',
      'initial_admin_activation_issued', 'initial_admin_activation_held', 'initial_admin_activated'));

GRANT SELECT (organization_id, user_id, credential_id, secret_hash, locked_until) ON faceaccess.user_credential TO faceaccess_activation_password_lookup_owner;
GRANT SELECT (organization_id, user_id, credential_id, failed_attempts, locked_until) ON faceaccess.user_credential TO faceaccess_activation_password_result_owner;
GRANT UPDATE (failed_attempts, locked_until, last_used_at) ON faceaccess.user_credential TO faceaccess_activation_password_result_owner;
GRANT SELECT (organization_id, user_id, credential_id, mfa_factor_id, mfa_secret_encrypted, mfa_key_ref,
    failed_attempts, locked_until, revoked_at, mfa_enrolled_at, mfa_last_counter)
    ON faceaccess.user_credential TO faceaccess_activation_totp_owner;
GRANT INSERT (organization_id, user_id, credential_type, mfa_factor_id, mfa_secret_encrypted, mfa_key_ref,
    created_at, expires_at) ON faceaccess.user_credential TO faceaccess_activation_totp_owner;
GRANT UPDATE (failed_attempts, locked_until, revoked_at) ON faceaccess.user_credential TO faceaccess_activation_totp_owner;
GRANT SELECT (organization_id, user_id, credential_id, mfa_factor_id, mfa_secret_encrypted, mfa_key_ref, locked_until,
    mfa_enrolled_at, mfa_last_counter, revoked_at)
    ON faceaccess.user_credential TO faceaccess_activation_finalize_owner;
GRANT UPDATE (mfa_enrolled_at, mfa_last_counter, last_used_at, expires_at, failed_attempts, locked_until)
    ON faceaccess.user_credential TO faceaccess_activation_finalize_owner;
CREATE POLICY activation_credential_select_1 ON faceaccess.user_credential FOR SELECT TO faceaccess_activation_password_lookup_owner
    USING (credential_type = 'PASSWORD');
CREATE POLICY activation_credential_select_2 ON faceaccess.user_credential FOR SELECT TO faceaccess_activation_password_result_owner
    USING (credential_type = 'PASSWORD');
CREATE POLICY activation_credential_select_3 ON faceaccess.user_credential FOR SELECT TO faceaccess_activation_totp_owner
    USING (credential_type = 'TOTP' AND mfa_enrolled_at IS NULL AND mfa_last_counter IS NULL);
CREATE POLICY activation_credential_select_4 ON faceaccess.user_credential FOR SELECT TO faceaccess_activation_finalize_owner
    USING (credential_type = 'TOTP' AND revoked_at IS NULL);
CREATE POLICY activation_password_result ON faceaccess.user_credential FOR UPDATE TO faceaccess_activation_password_result_owner
    USING (credential_type = 'PASSWORD' AND revoked_at IS NULL)
    WITH CHECK (credential_type = 'PASSWORD' AND revoked_at IS NULL);
CREATE POLICY activation_factor_insert ON faceaccess.user_credential FOR INSERT TO faceaccess_activation_totp_owner
    WITH CHECK (credential_type = 'TOTP' AND revoked_at IS NULL AND mfa_enrolled_at IS NULL AND mfa_last_counter IS NULL);
CREATE POLICY activation_factor_pending_update ON faceaccess.user_credential FOR UPDATE TO faceaccess_activation_totp_owner
    USING (credential_type = 'TOTP' AND revoked_at IS NULL AND mfa_enrolled_at IS NULL AND mfa_last_counter IS NULL)
    WITH CHECK (credential_type = 'TOTP' AND mfa_enrolled_at IS NULL AND mfa_last_counter IS NULL);
CREATE POLICY activation_factor_finalize ON faceaccess.user_credential FOR UPDATE TO faceaccess_activation_finalize_owner
    USING (credential_type = 'TOTP' AND revoked_at IS NULL AND mfa_enrolled_at IS NULL AND mfa_last_counter IS NULL)
    WITH CHECK (credential_type = 'TOTP' AND revoked_at IS NULL AND mfa_enrolled_at IS NOT NULL
        AND mfa_last_counter IS NOT NULL AND expires_at IS NULL);
GRANT SELECT (organization_id, user_id, role_id, is_active, deleted_at), UPDATE (is_active, updated_at)
    ON faceaccess.app_user TO faceaccess_activation_finalize_owner;
CREATE POLICY activation_user_select ON faceaccess.app_user FOR SELECT TO faceaccess_activation_finalize_owner USING (deleted_at IS NULL);
CREATE POLICY activation_user_finalize ON faceaccess.app_user FOR UPDATE TO faceaccess_activation_finalize_owner
    USING (NOT is_active AND deleted_at IS NULL) WITH CHECK (is_active AND deleted_at IS NULL);

CREATE TYPE faceaccess_api.initial_admin_activation_result AS (
    code text, state varchar(24), version bigint, expires_at timestamptz,
    claim_id uuid, claim_expires_at timestamptz, user_id bigint, role_id bigint,
    provisioning_audit_id bigint, password_enrollment_audit_id bigint, password_credential_id bigint,
    password_input_profile varchar(16), secret_hash text, factor_credential_id bigint,
    mfa_factor_id uuid, mfa_secret_encrypted bytea, mfa_key_ref text, server_time timestamptz,
    closed_at timestamptz, close_reason varchar(24), held boolean, hold_id uuid, occurred_at timestamptz
);
REVOKE ALL ON TYPE faceaccess_api.initial_admin_activation_result FROM PUBLIC;
GRANT USAGE ON TYPE faceaccess_api.initial_admin_activation_result TO faceaccess_activation_approval,
    faceaccess_admin_password_verifier,
    faceaccess_admin_mfa_verifier,
    faceaccess_activation_approval_owner,
    faceaccess_activation_password_lookup_owner,
    faceaccess_activation_password_result_owner,
    faceaccess_activation_totp_owner,
    faceaccess_activation_finalize_owner;

GRANT INSERT (organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id,
    password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref, identity_evidence_ref,
    proofing_operator_ref, approving_operator_ref, challenge_digest, created_at, expires_at) ON faceaccess_auth_internal.initial_admin_activation_flow TO faceaccess_activation_approval_owner;
CREATE POLICY activation_platform_insert ON faceaccess_auth_internal.initial_admin_activation_flow FOR INSERT TO faceaccess_activation_approval_owner
    WITH CHECK (state = 'CHALLENGE_PENDING' AND version = 0);
GRANT SELECT (organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id,
    password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref,
    identity_evidence_ref, proofing_operator_ref, approving_operator_ref, state, version,
    factor_credential_id, created_at, expires_at, identity_verified_at, password_verified_at,
    password_valid_until, challenge_attempts, password_attempts, totp_attempts, claim_id, claim_kind,
    claim_expires_at, closed_at, close_reason, challenge_digest),
    UPDATE (state, version, challenge_digest, handle_digest, identity_verified_at, challenge_attempts, claim_id, claim_kind, claim_expires_at, closed_at, close_reason) ON faceaccess_auth_internal.initial_admin_activation_flow TO faceaccess_activation_approval_owner;
CREATE POLICY activation_flow_select_1 ON faceaccess_auth_internal.initial_admin_activation_flow FOR SELECT TO faceaccess_activation_approval_owner USING (true);
CREATE POLICY activation_flow_update_1 ON faceaccess_auth_internal.initial_admin_activation_flow FOR UPDATE TO faceaccess_activation_approval_owner
    USING (closed_at IS NULL) WITH CHECK (state IN ('CHALLENGE_PENDING', 'PASSWORD_PENDING', 'CANCELLED', 'EXPIRED'));
GRANT SELECT (organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id,
    password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref,
    identity_evidence_ref, proofing_operator_ref, approving_operator_ref, state, version,
    factor_credential_id, created_at, expires_at, identity_verified_at, password_verified_at,
    password_valid_until, challenge_attempts, password_attempts, totp_attempts, claim_id, claim_kind,
    claim_expires_at, closed_at, close_reason, handle_digest),
    UPDATE (version, password_attempts, claim_id, claim_kind, claim_expires_at) ON faceaccess_auth_internal.initial_admin_activation_flow TO faceaccess_activation_password_lookup_owner;
CREATE POLICY activation_flow_select_2 ON faceaccess_auth_internal.initial_admin_activation_flow FOR SELECT TO faceaccess_activation_password_lookup_owner USING (state = 'PASSWORD_PENDING');
CREATE POLICY activation_flow_update_2 ON faceaccess_auth_internal.initial_admin_activation_flow FOR UPDATE TO faceaccess_activation_password_lookup_owner
    USING (state = 'PASSWORD_PENDING') WITH CHECK (state = 'PASSWORD_PENDING');
GRANT SELECT (organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id,
    password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref,
    identity_evidence_ref, proofing_operator_ref, approving_operator_ref, state, version,
    factor_credential_id, created_at, expires_at, identity_verified_at, password_verified_at,
    password_valid_until, challenge_attempts, password_attempts, totp_attempts, claim_id, claim_kind,
    claim_expires_at, closed_at, close_reason, handle_digest),
    UPDATE (state, version, handle_digest, password_verified_at, password_valid_until, claim_id, claim_kind, claim_expires_at, closed_at, close_reason) ON faceaccess_auth_internal.initial_admin_activation_flow TO faceaccess_activation_password_result_owner;
CREATE POLICY activation_flow_select_3 ON faceaccess_auth_internal.initial_admin_activation_flow FOR SELECT TO faceaccess_activation_password_result_owner USING (state IN ('PASSWORD_PENDING', 'PASSWORD_VERIFIED', 'CANCELLED'));
CREATE POLICY activation_flow_update_3 ON faceaccess_auth_internal.initial_admin_activation_flow FOR UPDATE TO faceaccess_activation_password_result_owner
    USING (state = 'PASSWORD_PENDING') WITH CHECK (state IN ('PASSWORD_PENDING', 'PASSWORD_VERIFIED', 'CANCELLED'));
GRANT SELECT (organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id,
    password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref,
    identity_evidence_ref, proofing_operator_ref, approving_operator_ref, state, version,
    factor_credential_id, created_at, expires_at, identity_verified_at, password_verified_at,
    password_valid_until, challenge_attempts, password_attempts, totp_attempts, claim_id, claim_kind,
    claim_expires_at, closed_at, close_reason, handle_digest),
    UPDATE (state, version, handle_digest, factor_credential_id, totp_attempts, claim_id, claim_kind, claim_expires_at, closed_at, close_reason) ON faceaccess_auth_internal.initial_admin_activation_flow TO faceaccess_activation_totp_owner;
CREATE POLICY activation_flow_select_4 ON faceaccess_auth_internal.initial_admin_activation_flow FOR SELECT TO faceaccess_activation_totp_owner USING (state IN ('PASSWORD_VERIFIED', 'TOTP_PENDING', 'CANCELLED', 'EXPIRED'));
CREATE POLICY activation_flow_update_4 ON faceaccess_auth_internal.initial_admin_activation_flow FOR UPDATE TO faceaccess_activation_totp_owner
    USING (state IN ('PASSWORD_VERIFIED', 'TOTP_PENDING')) WITH CHECK (state IN ('PASSWORD_VERIFIED', 'TOTP_PENDING', 'CANCELLED'));
GRANT SELECT (organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id,
    password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref,
    identity_evidence_ref, proofing_operator_ref, approving_operator_ref, state, version,
    factor_credential_id, created_at, expires_at, identity_verified_at, password_verified_at,
    password_valid_until, challenge_attempts, password_attempts, totp_attempts, claim_id, claim_kind,
    claim_expires_at, closed_at, close_reason, handle_digest),
    UPDATE (state, version, handle_digest, claim_id, claim_kind, claim_expires_at, closed_at, close_reason) ON faceaccess_auth_internal.initial_admin_activation_flow TO faceaccess_activation_finalize_owner;
CREATE POLICY activation_flow_select_5 ON faceaccess_auth_internal.initial_admin_activation_flow FOR SELECT TO faceaccess_activation_finalize_owner USING (state IN ('TOTP_PENDING', 'ACTIVATED'));
CREATE POLICY activation_flow_update_5 ON faceaccess_auth_internal.initial_admin_activation_flow FOR UPDATE TO faceaccess_activation_finalize_owner
    USING (state = 'TOTP_PENDING') WITH CHECK (state = 'ACTIVATED');

CREATE FUNCTION faceaccess_auth_internal.enter_activation(p_org bigint, p_id uuid)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $body$
BEGIN
    IF p_org IS NULL OR p_org <= 0 OR p_id IS NULL OR p_id = '00000000-0000-0000-0000-000000000000'
       OR current_setting('transaction_isolation') <> 'read committed'
       OR faceaccess.current_tenant_id() IS NOT NULL THEN
        RAISE EXCEPTION 'Activation transaction is not authorized' USING ERRCODE = '42501';
    END IF;
    PERFORM pg_advisory_xact_lock(p_org);
    PERFORM faceaccess.set_tenant_context(p_org);
END;
$body$;

CREATE FUNCTION faceaccess_auth_internal.write_activation_audit(
    p_org bigint, p_user bigint, p_request uuid, p_action text, p_outcome text,
    p_at timestamptz, p_metadata jsonb)
RETURNS void LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $body$
    INSERT INTO faceaccess.audit_log
        (organization_id, actor_type, action, target_type, target_id, outcome, occurred_at, request_id, metadata)
    VALUES (p_org, 'SYSTEM', p_action, 'app_user', p_user, p_outcome, p_at, p_request,
        p_metadata || jsonb_build_object('database_principal', session_user));
$body$;

CREATE FUNCTION faceaccess_auth_internal.activation_digest(p_digest bytea)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $body$
    SELECT octet_length(p_digest) IS NOT DISTINCT FROM 32;
$body$;

CREATE FUNCTION faceaccess_auth_internal.activation_envelope(p_envelope bytea, p_key_ref text)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $body$
    SELECT CASE WHEN octet_length(p_envelope) BETWEEN 55 AND 4150
        THEN (get_byte(p_envelope, 0) = 1 AND get_byte(p_envelope, 1) = 1
            AND get_byte(p_envelope, 2) = 0 AND get_byte(p_envelope, 3) = 0
            AND get_byte(p_envelope, 4) * 256 + get_byte(p_envelope, 5) = octet_length(p_envelope) - 54
            AND octet_length(p_key_ref) BETWEEN 1 AND 256 AND p_key_ref ~ '[^[:space:]]') IS TRUE
        ELSE false END;
$body$;
ALTER TABLE faceaccess.user_credential ADD CONSTRAINT activation_totp_envelope
    CHECK (credential_type <> 'TOTP' OR faceaccess_auth_internal.activation_envelope(mfa_secret_encrypted, mfa_key_ref));
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.activation_envelope(bytea, text)
    TO faceaccess_activation_totp_owner, faceaccess_activation_finalize_owner,
    faceaccess_activation_password_result_owner, faceaccess_enrollment_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.enter_activation(bigint, uuid),
    faceaccess_auth_internal.write_activation_audit(bigint, bigint, uuid, text, text, timestamptz, jsonb),
    faceaccess_auth_internal.activation_digest(bytea)
    TO faceaccess_activation_approval_owner,
    faceaccess_activation_password_lookup_owner,
    faceaccess_activation_password_result_owner,
    faceaccess_activation_totp_owner,
    faceaccess_activation_finalize_owner;

CREATE FUNCTION faceaccess_auth_internal.assert_original_inactive_subject(
    p_org bigint, p_user bigint, p_prov uuid, p_enrollment uuid)
RETURNS TABLE (role_id bigint, provisioning_audit_id bigint, password_enrollment_audit_id bigint,
    enrollment_metadata jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET row_security = on AS $body$
BEGIN
    IF (faceaccess.current_tenant_id() = p_org AND p_user > 0 AND p_prov <> p_enrollment) IS NOT TRUE THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT r.role_id, provision.audit_log_id, enrolled.audit_log_id, enrolled.metadata
    FROM faceaccess.organization o
    JOIN faceaccess.app_user u USING (organization_id)
    JOIN faceaccess.role r ON r.organization_id = u.organization_id AND r.role_id = u.role_id
    JOIN faceaccess.audit_log provision ON provision.organization_id = o.organization_id
    JOIN faceaccess.audit_log enrolled ON enrolled.organization_id = o.organization_id
    JOIN faceaccess.audit_log approved ON approved.organization_id = o.organization_id
    WHERE o.organization_id = p_org AND u.user_id = p_user
        AND o.is_active AND o.deleted_at IS NULL AND NOT u.is_active AND u.deleted_at IS NULL
        AND r.is_system_role AND r.name = 'Administrator'
        AND r.created_at = provision.occurred_at AND u.created_at = provision.occurred_at
        AND o.created_at = provision.occurred_at
        AND provision.action = 'organization_provisioned' AND provision.target_type = 'organization'
        AND provision.target_id = p_org AND provision.request_id = p_prov
        AND provision.actor_type = 'SYSTEM' AND provision.actor_user_id IS NULL AND provision.outcome = 'SUCCESS'
        AND (NOT provision.metadata ? 'administrator_user_id'
          OR provision.metadata->'administrator_user_id' = to_jsonb(p_user))
        AND enrolled.action = 'initial_admin_password_enrolled' AND enrolled.target_type = 'app_user'
        AND enrolled.target_id = p_user AND enrolled.request_id = p_enrollment
        AND enrolled.actor_type = 'SYSTEM' AND enrolled.actor_user_id IS NULL AND enrolled.outcome = 'SUCCESS'
        AND enrolled.metadata->'provisioning_request_id' = to_jsonb(p_prov)
        AND approved.action = 'initial_admin_enrollment_authorized' AND approved.target_type = 'app_user'
        AND approved.target_id = p_user AND approved.request_id = p_enrollment
        AND approved.actor_type = 'SYSTEM' AND approved.actor_user_id IS NULL AND approved.outcome = 'SUCCESS'
        AND approved.metadata->'provisioning_request_id' = to_jsonb(p_prov)
        AND enrolled.occurred_at >= approved.occurred_at
        AND enrolled.occurred_at < approved.occurred_at + interval '10 minutes'
        AND approved.occurred_at >= provision.occurred_at
        AND NOT EXISTS (SELECT FROM faceaccess.app_user other_user
            WHERE other_user.organization_id = p_org AND other_user.user_id <> p_user AND other_user.deleted_at IS NULL)
        AND NOT EXISTS (SELECT FROM faceaccess.audit_log evidence
            WHERE evidence.organization_id = p_org AND evidence.action = 'initial_admin_activated');
END;
$body$;

CREATE FUNCTION faceaccess_auth_internal.resolve_initial_activation_subject(
    p_org bigint, p_user bigint, p_prov uuid, p_enrollment uuid, p_legacy uuid,
    p_profile text, p_factor bigint DEFAULT NULL)
RETURNS TABLE (role_id bigint, provisioning_audit_id bigint, password_enrollment_audit_id bigint,
    password_credential_id bigint, binding_mode varchar(10), password_input_profile varchar(16))
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET row_security = on AS $body$
DECLARE
    subject record;
    password_id bigint;
    now_at timestamptz := clock_timestamp();
    mode varchar(10);
    profile varchar(16);
BEGIN
    SELECT * INTO subject FROM faceaccess_auth_internal.assert_original_inactive_subject(p_org, p_user, p_prov, p_enrollment);
    IF NOT FOUND THEN RETURN; END IF;
    IF (SELECT array_agg(capability_code::text ORDER BY capability_code::text COLLATE "C")
        FROM faceaccess.role_capability c WHERE c.organization_id = p_org AND c.role_id = subject.role_id)
        IS DISTINCT FROM ARRAY['manage_access_permissions','manage_access_plans','manage_biometrics','manage_devices',
            'manage_locations','manage_roles','manage_subscriptions','manage_users','manual_gate_control',
            'receive_security_alerts','view_access_logs','view_audit_logs','view_notification_history']
       OR EXISTS (SELECT FROM faceaccess.auth_session s WHERE s.organization_id = p_org AND s.user_id = p_user)
       OR EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id = p_org AND a.action = 'initial_admin_activation_held')
       OR EXISTS (SELECT FROM faceaccess.user_credential c WHERE c.organization_id = p_org AND c.user_id = p_user AND (
            c.credential_type = 'RECOVERY_CODE' OR c.credential_type = 'TOTP' AND (
                c.mfa_enrolled_at IS NOT NULL OR c.mfa_last_counter IS NOT NULL
                OR c.revoked_at IS NULL AND c.credential_id IS DISTINCT FROM p_factor)))
       OR p_factor IS NOT NULL AND NOT EXISTS (SELECT FROM faceaccess.user_credential c
            WHERE c.organization_id = p_org AND c.user_id = p_user AND c.credential_id = p_factor
              AND c.credential_type = 'TOTP' AND c.revoked_at IS NULL AND c.expires_at > now_at)
       OR (SELECT count(*) FROM faceaccess.user_credential c
           WHERE c.organization_id = p_org AND c.user_id = p_user AND c.credential_type = 'PASSWORD') <> 1 THEN
        RETURN;
    END IF;
    SELECT c.credential_id INTO password_id FROM faceaccess.user_credential c
    WHERE c.organization_id = p_org AND c.user_id = p_user AND c.credential_type = 'PASSWORD'
        AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at > now_at);
    IF NOT FOUND THEN RETURN; END IF;

    IF subject.enrollment_metadata ?| ARRAY['password_credential_id', 'password_input_profile'] THEN
        IF (p_legacy IS NULL AND p_profile IS NULL
           AND subject.enrollment_metadata->'password_credential_id' = to_jsonb(password_id)
           AND subject.enrollment_metadata->>'password_input_profile' = 'UTF8_NFC_V1') IS NOT TRUE THEN
            RETURN;
        END IF;
        mode := 'RECEIPT';
        profile := 'UTF8_NFC_V1';
    ELSE
        IF (p_legacy IS NOT NULL AND p_legacy <> '00000000-0000-0000-0000-000000000000'
            AND p_profile IN ('UTF8_NFC_V1', 'UTF8_EXACT_V1')) IS NOT TRUE THEN RETURN; END IF;
        mode := 'LEGACY';
        profile := p_profile;
    END IF;
    IF EXISTS (SELECT FROM faceaccess.audit_log a
        WHERE a.organization_id = p_org AND a.action = 'initial_admin_activation_issued' AND
        (a.target_id, a.metadata->'role_id', a.metadata->'provisioning_audit_id',
         a.metadata->'password_enrollment_audit_id', a.metadata->'password_credential_id', a.metadata->>'binding_mode',
         a.metadata->>'password_input_profile', a.metadata->>'legacy_provenance_ref') IS DISTINCT FROM
        (p_user, to_jsonb(subject.role_id), to_jsonb(subject.provisioning_audit_id), to_jsonb(subject.password_enrollment_audit_id),
         to_jsonb(password_id), mode::text, profile::text, p_legacy::text)) THEN RETURN;
    END IF;
    RETURN QUERY SELECT subject.role_id, subject.provisioning_audit_id, subject.password_enrollment_audit_id,
        password_id, mode, profile;
END;
$body$;

CREATE FUNCTION faceaccess_auth_internal.assert_initial_activation_subject(
    p_org bigint, p_user bigint, p_role bigint, p_prov_audit bigint, p_enrollment_audit bigint,
    p_password bigint, p_mode text, p_profile text, p_legacy uuid, p_factor bigint)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET row_security = on AS $body$
    SELECT EXISTS (
        SELECT FROM faceaccess.audit_log provision
        JOIN faceaccess.audit_log enrollment USING (organization_id)
        CROSS JOIN LATERAL faceaccess_auth_internal.resolve_initial_activation_subject(
            p_org, p_user, provision.request_id, enrollment.request_id, p_legacy,
            CASE WHEN p_mode = 'LEGACY' THEN p_profile END, p_factor) resolved
        WHERE provision.organization_id = p_org AND provision.audit_log_id = p_prov_audit
           AND enrollment.audit_log_id = p_enrollment_audit AND resolved.role_id = p_role
           AND resolved.provisioning_audit_id = p_prov_audit AND resolved.password_enrollment_audit_id = p_enrollment_audit
           AND resolved.password_credential_id = p_password AND resolved.binding_mode = p_mode
           AND resolved.password_input_profile = p_profile);
$body$;

CREATE FUNCTION faceaccess_auth_internal.read_initial_admin_hold(p_org bigint, p_user bigint, p_hold uuid)
RETURNS TABLE (hold_id uuid, occurred_at timestamptz)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET row_security = on AS $body$
    SELECT a.request_id, a.occurred_at FROM faceaccess.audit_log a
    WHERE faceaccess.current_tenant_id() = p_org AND a.organization_id = p_org AND a.target_id = p_user
        AND a.action = 'initial_admin_activation_held' AND (p_hold IS NULL OR a.request_id = p_hold);
$body$;


GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.assert_original_inactive_subject(bigint, bigint, uuid, uuid),
    faceaccess_auth_internal.resolve_initial_activation_subject(bigint, bigint, uuid, uuid, uuid, text, bigint),
    faceaccess_auth_internal.read_initial_admin_hold(bigint, bigint, uuid) TO faceaccess_activation_approval_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.assert_initial_activation_subject(bigint, bigint, bigint, bigint, bigint, bigint, text, text, uuid, bigint)
    TO faceaccess_activation_approval_owner,
    faceaccess_activation_password_lookup_owner,
    faceaccess_activation_password_result_owner,
    faceaccess_activation_totp_owner,
    faceaccess_activation_finalize_owner;
ALTER FUNCTION faceaccess_auth_internal.assert_original_inactive_subject(bigint, bigint, uuid, uuid) OWNER TO faceaccess_activation_eligibility_owner;
ALTER FUNCTION faceaccess_auth_internal.resolve_initial_activation_subject(bigint, bigint, uuid, uuid, uuid, text, bigint) OWNER TO faceaccess_activation_eligibility_owner;
ALTER FUNCTION faceaccess_auth_internal.assert_initial_activation_subject(bigint, bigint, bigint, bigint, bigint, bigint, text, text, uuid, bigint) OWNER TO faceaccess_activation_eligibility_owner;
ALTER FUNCTION faceaccess_auth_internal.read_initial_admin_hold(bigint, bigint, uuid) OWNER TO faceaccess_activation_eligibility_owner;
REVOKE CREATE ON SCHEMA faceaccess_auth_internal FROM faceaccess_activation_eligibility_owner;

-- Non-secret historical counts include closed flows, independently of stage-specific caller policies.
GRANT SELECT (organization_id, user_id, created_at, expires_at, challenge_attempts, password_attempts, totp_attempts)
    ON faceaccess_auth_internal.initial_admin_activation_flow TO faceaccess_activation_eligibility_owner;
CREATE POLICY activation_budget_read ON faceaccess_auth_internal.initial_admin_activation_flow FOR SELECT TO faceaccess_activation_eligibility_owner USING (true);
GRANT CREATE ON SCHEMA faceaccess_auth_internal TO faceaccess_activation_eligibility_owner;
CREATE FUNCTION faceaccess_auth_internal.activation_budget(
    p_org bigint, p_user bigint, p_kind text, p_now timestamptz, p_reserved integer DEFAULT 0)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET row_security = on AS $body$
    SELECT faceaccess.current_tenant_id() = p_org AND p_reserved IN (0, 1) AND CASE p_kind
        WHEN 'ISSUE' THEN count(*) FILTER (WHERE created_at > p_now - interval '1 hour') < 3
        WHEN 'CHALLENGE' THEN coalesce(sum(challenge_attempts) FILTER (WHERE expires_at > p_now - interval '10 minutes'), 0) + p_reserved < 5
        WHEN 'PASSWORD' THEN coalesce(sum(password_attempts) FILTER (WHERE expires_at > p_now - interval '5 minutes'), 0) < 5
        WHEN 'TOTP_VERIFY' THEN coalesce(sum(totp_attempts) FILTER (WHERE expires_at > p_now - interval '5 minutes'), 0) < 5
        ELSE false END
    FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE organization_id = p_org AND user_id = p_user;
$body$;

GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.activation_budget(bigint, bigint, text, timestamptz, integer)
    TO faceaccess_activation_approval_owner, faceaccess_activation_password_lookup_owner,
    faceaccess_activation_password_result_owner, faceaccess_activation_totp_owner;
ALTER FUNCTION faceaccess_auth_internal.activation_budget(bigint, bigint, text, timestamptz, integer)
    OWNER TO faceaccess_activation_eligibility_owner;
REVOKE CREATE ON SCHEMA faceaccess_auth_internal FROM faceaccess_activation_eligibility_owner;

CREATE FUNCTION faceaccess_auth_internal.activation_operators(p_evidence uuid, p_proofing uuid, p_approving uuid)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $body$
    SELECT (p_evidence <> '00000000-0000-0000-0000-000000000000'
        AND p_proofing <> '00000000-0000-0000-0000-000000000000'
        AND p_approving <> '00000000-0000-0000-0000-000000000000' AND p_proofing <> p_approving) IS TRUE;
$body$;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.activation_operators(uuid, uuid, uuid) TO faceaccess_activation_approval_owner;

CREATE FUNCTION faceaccess_api.issue_initial_admin_activation(p_organization_id bigint, p_flow_id uuid, p_user_id bigint, p_provisioning_request_id uuid, p_enrollment_request_id uuid, p_challenge_digest bytea, p_identity_evidence_ref uuid, p_proofing_operator_ref uuid, p_approving_operator_ref uuid, p_legacy_provenance_ref uuid, p_legacy_input_profile text)
RETURNS faceaccess_api.initial_admin_activation_result
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET row_security = on SET lock_timeout = '5s' AS $body$
DECLARE
    result faceaccess_api.initial_admin_activation_result;
    subject record;
    now_at timestamptz;
BEGIN
    result.code := 'DENIED';
    PERFORM faceaccess_auth_internal.enter_activation(p_organization_id, p_flow_id);
    IF (p_flow_id <> p_provisioning_request_id AND p_flow_id <> p_enrollment_request_id) IS NOT TRUE
       OR NOT faceaccess_auth_internal.activation_digest(p_challenge_digest)
       OR NOT faceaccess_auth_internal.activation_operators(p_identity_evidence_ref, p_proofing_operator_ref, p_approving_operator_ref) THEN
        RETURN result;
    END IF;
    SELECT * INTO subject FROM faceaccess_auth_internal.resolve_initial_activation_subject(
        p_organization_id, p_user_id, p_provisioning_request_id, p_enrollment_request_id,
        p_legacy_provenance_ref, p_legacy_input_profile);
    IF NOT FOUND THEN RETURN result; END IF;
    now_at := clock_timestamp();
    IF EXISTS (SELECT FROM faceaccess_auth_internal.initial_admin_activation_flow
        WHERE organization_id = p_organization_id AND (flow_id = p_flow_id OR user_id = p_user_id AND closed_at IS NULL))
        OR NOT faceaccess_auth_internal.activation_budget(p_organization_id, p_user_id, 'ISSUE', now_at) THEN RETURN result; END IF;
    INSERT INTO faceaccess_auth_internal.initial_admin_activation_flow
        (organization_id, flow_id, user_id, role_id, provisioning_audit_id,
         password_enrollment_audit_id, password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref,
         identity_evidence_ref, proofing_operator_ref, approving_operator_ref, challenge_digest, created_at, expires_at)
    VALUES (p_organization_id, p_flow_id, p_user_id, subject.role_id, subject.provisioning_audit_id,
        subject.password_enrollment_audit_id, subject.password_credential_id, subject.binding_mode, subject.password_input_profile,
        p_legacy_provenance_ref, p_identity_evidence_ref, p_proofing_operator_ref, p_approving_operator_ref,
        p_challenge_digest, now_at, now_at + interval '10 minutes')
    ON CONFLICT (flow_id) DO NOTHING;
    IF NOT FOUND THEN RETURN result; END IF;
    PERFORM faceaccess_auth_internal.write_activation_audit(p_organization_id, p_user_id, p_flow_id,
        'initial_admin_activation_issued', 'SUCCESS', now_at,
        jsonb_build_object('role_id', subject.role_id, 'provisioning_audit_id', subject.provisioning_audit_id,
            'password_enrollment_audit_id', subject.password_enrollment_audit_id,
            'password_credential_id', subject.password_credential_id, 'binding_mode', subject.binding_mode,
            'password_input_profile', subject.password_input_profile, 'legacy_provenance_ref', p_legacy_provenance_ref,
            'identity_evidence_ref', p_identity_evidence_ref, 'proofing_operator_ref', p_proofing_operator_ref,
            'approving_operator_ref', p_approving_operator_ref, 'expires_at', now_at + interval '10 minutes'));
    result.code := 'CREATED';
    result.state := 'CHALLENGE_PENDING';
    result.version := 0;
    result.expires_at := now_at + interval '10 minutes';
    RETURN result;
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_api.issue_initial_admin_activation(bigint, uuid, bigint, uuid, uuid, bytea, uuid, uuid, uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.issue_initial_admin_activation(bigint, uuid, bigint, uuid, uuid, bytea, uuid, uuid, uuid, uuid, text) TO faceaccess_activation_approval;
ALTER FUNCTION faceaccess_api.issue_initial_admin_activation(bigint, uuid, bigint, uuid, uuid, bytea, uuid, uuid, uuid, uuid, text) OWNER TO faceaccess_activation_approval_owner;

CREATE FUNCTION faceaccess_api.redeem_initial_admin_activation(p_organization_id bigint, p_flow_id uuid, p_challenge_digest bytea, p_next_handle_digest bytea)
RETURNS faceaccess_api.initial_admin_activation_result
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET row_security = on SET lock_timeout = '5s' AS $body$
DECLARE
    result faceaccess_api.initial_admin_activation_result;
    flow record;
    now_at timestamptz;
BEGIN
    result.code := 'DENIED';
    PERFORM faceaccess_auth_internal.enter_activation(p_organization_id, p_flow_id);
    SELECT organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id,
           password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref,
           identity_evidence_ref, proofing_operator_ref, approving_operator_ref, state, version,
           factor_credential_id, created_at, expires_at, identity_verified_at, password_verified_at,
           password_valid_until, challenge_attempts, password_attempts, totp_attempts, claim_id, claim_kind,
           claim_expires_at, closed_at,
           close_reason, challenge_digest
      INTO flow
      FROM faceaccess_auth_internal.initial_admin_activation_flow
     WHERE organization_id = p_organization_id AND flow_id = p_flow_id;
    IF NOT FOUND OR flow.state <> 'CHALLENGE_PENDING'  THEN RETURN result; END IF;
    IF NOT faceaccess_auth_internal.activation_digest(p_challenge_digest) OR NOT faceaccess_auth_internal.activation_digest(p_next_handle_digest)
       OR NOT faceaccess_auth_internal.assert_initial_activation_subject(p_organization_id, flow.user_id, flow.role_id,
        flow.provisioning_audit_id, flow.password_enrollment_audit_id, flow.password_credential_id,
        flow.binding_mode, flow.password_input_profile, flow.legacy_provenance_ref, flow.factor_credential_id) THEN RETURN result; END IF;
    now_at := clock_timestamp();
    IF NOT (now_at < flow.expires_at) OR flow.challenge_attempts >= 5
       OR NOT faceaccess_auth_internal.activation_budget(p_organization_id, flow.user_id, 'CHALLENGE', now_at) THEN RETURN result; END IF;
    IF flow.challenge_digest IS DISTINCT FROM p_challenge_digest THEN
        IF flow.challenge_attempts = 4 OR NOT faceaccess_auth_internal.activation_budget(
            p_organization_id, flow.user_id, 'CHALLENGE', now_at, 1) THEN
            UPDATE faceaccess_auth_internal.initial_admin_activation_flow
        SET challenge_attempts = challenge_attempts + 1, state = 'CANCELLED', closed_at = now_at,
            close_reason = 'ATTEMPT_LIMIT', challenge_digest = NULL, version = version + 1
        WHERE organization_id = p_organization_id AND flow_id = p_flow_id AND version = flow.version;
    IF NOT FOUND THEN RAISE EXCEPTION 'Activation flow changed'; END IF;
            PERFORM faceaccess_auth_internal.write_activation_audit(p_organization_id, flow.user_id, p_flow_id,
        'initial_admin_activation_closed', 'SUCCESS', now_at,
        jsonb_build_object('version', flow.version + 1, 'state', 'CANCELLED', 'reason', 'ATTEMPT_LIMIT',
            'operator_ref', NULL, 'evidence_ref', NULL));
        ELSE
            UPDATE faceaccess_auth_internal.initial_admin_activation_flow
        SET challenge_attempts = challenge_attempts + 1, version = version + 1
        WHERE organization_id = p_organization_id AND flow_id = p_flow_id AND version = flow.version;
    IF NOT FOUND THEN RAISE EXCEPTION 'Activation flow changed'; END IF;
        END IF;
        PERFORM faceaccess_auth_internal.write_activation_audit(p_organization_id, flow.user_id, p_flow_id,
        'initial_admin_activation_failed', 'DENIED', now_at,
        jsonb_build_object('version', flow.version + 1, 'phase', 'CHALLENGE', 'reason', 'BAD_CHALLENGE', 'claim_id', NULL));
        RETURN result;
    END IF;
    UPDATE faceaccess_auth_internal.initial_admin_activation_flow
        SET state = 'PASSWORD_PENDING', challenge_attempts = challenge_attempts + 1,
            challenge_digest = NULL, identity_verified_at = now_at, handle_digest = p_next_handle_digest, version = version + 1
        WHERE organization_id = p_organization_id AND flow_id = p_flow_id AND version = flow.version;
    IF NOT FOUND THEN RAISE EXCEPTION 'Activation flow changed'; END IF;
    PERFORM faceaccess_auth_internal.write_activation_audit(p_organization_id, flow.user_id, p_flow_id,
        'initial_admin_activation_identity_verified', 'SUCCESS', now_at,
        jsonb_build_object('version', flow.version + 1));
    result.code := 'ADVANCED';
    result.state := 'PASSWORD_PENDING';
    result.version := flow.version + 1;
    result.expires_at := flow.expires_at;
    RETURN result;
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_api.redeem_initial_admin_activation(bigint, uuid, bytea, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.redeem_initial_admin_activation(bigint, uuid, bytea, bytea) TO faceaccess_activation_approval;
ALTER FUNCTION faceaccess_api.redeem_initial_admin_activation(bigint, uuid, bytea, bytea) OWNER TO faceaccess_activation_approval_owner;

CREATE FUNCTION faceaccess_api.close_initial_admin_activation(p_organization_id bigint, p_flow_id uuid, p_version bigint, p_reason text, p_operator_ref uuid, p_evidence_ref uuid)
RETURNS faceaccess_api.initial_admin_activation_result
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET row_security = on SET lock_timeout = '5s' AS $body$
DECLARE
    result faceaccess_api.initial_admin_activation_result;
    flow record;
    now_at timestamptz;
    terminal text;
BEGIN
    result.code := 'DENIED';
    PERFORM faceaccess_auth_internal.enter_activation(p_organization_id, p_flow_id);
    SELECT organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id,
           password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref,
           identity_evidence_ref, proofing_operator_ref, approving_operator_ref, state, version,
           factor_credential_id, created_at, expires_at, identity_verified_at, password_verified_at,
           password_valid_until, challenge_attempts, password_attempts, totp_attempts, claim_id, claim_kind,
           claim_expires_at, closed_at,
           close_reason
      INTO flow
      FROM faceaccess_auth_internal.initial_admin_activation_flow
     WHERE organization_id = p_organization_id AND flow_id = p_flow_id;
    IF NOT FOUND OR flow.closed_at IS NOT NULL OR flow.version IS DISTINCT FROM p_version THEN RETURN result; END IF;
    now_at := clock_timestamp();
    IF p_reason IN ('OPERATOR_CANCEL','HANDOFF_LOST') AND p_operator_ref IS NOT NULL AND p_evidence_ref IS NOT NULL
        AND p_operator_ref <> '00000000-0000-0000-0000-000000000000'
        AND p_evidence_ref <> '00000000-0000-0000-0000-000000000000' THEN
        terminal := 'CANCELLED';
    ELSIF p_operator_ref IS NULL AND p_evidence_ref IS NULL AND (
        p_reason = 'DEADLINE' AND (now_at >= flow.expires_at OR now_at >= flow.password_valid_until)
        OR p_reason = 'CLAIM_TIMEOUT' AND now_at >= flow.claim_expires_at) THEN
        terminal := 'EXPIRED';
    ELSE RETURN result; END IF;
    UPDATE faceaccess_auth_internal.initial_admin_activation_flow
        SET state = terminal, closed_at = now_at, close_reason = p_reason,
            challenge_digest = NULL, handle_digest = NULL, claim_id = NULL, claim_kind = NULL, claim_expires_at = NULL, version = version + 1
        WHERE organization_id = p_organization_id AND flow_id = p_flow_id AND version = flow.version;
    IF NOT FOUND THEN RAISE EXCEPTION 'Activation flow changed'; END IF;
    PERFORM faceaccess_auth_internal.write_activation_audit(p_organization_id, flow.user_id, p_flow_id,
        'initial_admin_activation_closed', 'SUCCESS', now_at,
        jsonb_build_object('version', flow.version + 1, 'state', terminal, 'reason', p_reason,
            'operator_ref', p_operator_ref, 'evidence_ref', p_evidence_ref));
    result.code := 'CLOSED';
    result.state := terminal;
    result.version := flow.version + 1;
    result.expires_at := flow.expires_at;
    result.closed_at := now_at;
    result.close_reason := p_reason;
    RETURN result;
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_api.close_initial_admin_activation(bigint, uuid, bigint, text, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.close_initial_admin_activation(bigint, uuid, bigint, text, uuid, uuid) TO faceaccess_activation_approval;
ALTER FUNCTION faceaccess_api.close_initial_admin_activation(bigint, uuid, bigint, text, uuid, uuid) OWNER TO faceaccess_activation_approval_owner;

CREATE FUNCTION faceaccess_api.get_initial_admin_activation_status(p_organization_id bigint, p_flow_id uuid)
RETURNS faceaccess_api.initial_admin_activation_result
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET row_security = on SET lock_timeout = '5s' AS $body$
DECLARE
    result faceaccess_api.initial_admin_activation_result;
    flow record;
BEGIN
    result.code := 'DENIED';
    PERFORM faceaccess_auth_internal.enter_activation(p_organization_id, p_flow_id);
    SELECT organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id,
           password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref,
           identity_evidence_ref, proofing_operator_ref, approving_operator_ref, state, version,
           factor_credential_id, created_at, expires_at, identity_verified_at, password_verified_at,
           password_valid_until, challenge_attempts, password_attempts, totp_attempts, claim_id, claim_kind,
           claim_expires_at, closed_at,
           close_reason
      INTO flow
      FROM faceaccess_auth_internal.initial_admin_activation_flow
     WHERE organization_id = p_organization_id AND flow_id = p_flow_id;
    IF NOT FOUND THEN RETURN result; END IF;
    result.user_id := flow.user_id;
    result.role_id := flow.role_id;
    result.provisioning_audit_id := flow.provisioning_audit_id;
    result.password_enrollment_audit_id := flow.password_enrollment_audit_id;
    result.password_credential_id := flow.password_credential_id;
    result.factor_credential_id := flow.factor_credential_id;
    result.closed_at := flow.closed_at;
    result.close_reason := flow.close_reason;
    result.held := EXISTS (SELECT FROM faceaccess_auth_internal.read_initial_admin_hold(p_organization_id, flow.user_id, NULL));
    result.code := CASE flow.state WHEN 'ACTIVATED' THEN 'ACTIVATED'
        WHEN 'CANCELLED' THEN 'CLOSED' WHEN 'EXPIRED' THEN 'CLOSED' ELSE 'ADVANCED' END;
    result.state := flow.state;
    result.version := flow.version;
    result.expires_at := flow.expires_at;
    RETURN result;
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_api.get_initial_admin_activation_status(bigint, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.get_initial_admin_activation_status(bigint, uuid) TO faceaccess_activation_approval;
ALTER FUNCTION faceaccess_api.get_initial_admin_activation_status(bigint, uuid) OWNER TO faceaccess_activation_approval_owner;

CREATE FUNCTION faceaccess_api.hold_initial_admin_activation(p_organization_id bigint, p_user_id bigint, p_provisioning_request_id uuid, p_enrollment_request_id uuid, p_hold_id uuid, p_identity_evidence_ref uuid, p_proofing_operator_ref uuid, p_approving_operator_ref uuid)
RETURNS faceaccess_api.initial_admin_activation_result
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET row_security = on SET lock_timeout = '5s' AS $body$
DECLARE
    result faceaccess_api.initial_admin_activation_result;
    flow record;
    now_at timestamptz;
    subject record;
BEGIN
    result.code := 'DENIED';
    PERFORM faceaccess_auth_internal.enter_activation(p_organization_id, p_hold_id);
    IF NOT faceaccess_auth_internal.activation_operators(p_identity_evidence_ref, p_proofing_operator_ref, p_approving_operator_ref)
       OR (p_hold_id <> p_provisioning_request_id AND p_hold_id <> p_enrollment_request_id) IS NOT TRUE THEN RETURN result; END IF;
    SELECT * INTO subject FROM faceaccess_auth_internal.assert_original_inactive_subject(
        p_organization_id, p_user_id, p_provisioning_request_id, p_enrollment_request_id);
    IF NOT FOUND OR EXISTS (SELECT FROM faceaccess_auth_internal.read_initial_admin_hold(p_organization_id, p_user_id, NULL)) THEN
        RETURN result;
    END IF;
    SELECT flow_id, user_id, version INTO flow FROM faceaccess_auth_internal.initial_admin_activation_flow
       WHERE organization_id = p_organization_id AND user_id = p_user_id AND closed_at IS NULL;
    now_at := clock_timestamp();
    IF FOUND THEN
        UPDATE faceaccess_auth_internal.initial_admin_activation_flow
        SET state = 'CANCELLED', closed_at = now_at, close_reason = 'PLATFORM_HOLD',
            challenge_digest = NULL, handle_digest = NULL, claim_id = NULL, claim_kind = NULL, claim_expires_at = NULL, version = version + 1
        WHERE organization_id = p_organization_id AND flow_id = flow.flow_id AND version = flow.version;
    IF NOT FOUND THEN RAISE EXCEPTION 'Activation flow changed'; END IF;
        PERFORM faceaccess_auth_internal.write_activation_audit(p_organization_id, flow.user_id, flow.flow_id,
        'initial_admin_activation_closed', 'SUCCESS', now_at,
        jsonb_build_object('version', flow.version + 1, 'state', 'CANCELLED', 'reason', 'PLATFORM_HOLD',
            'operator_ref', p_approving_operator_ref, 'evidence_ref', p_identity_evidence_ref));
    END IF;
    PERFORM faceaccess_auth_internal.write_activation_audit(p_organization_id, p_user_id, p_hold_id,
        'initial_admin_activation_held', 'SUCCESS', now_at,
        jsonb_build_object('provisioning_audit_id', subject.provisioning_audit_id, 'password_enrollment_audit_id', subject.password_enrollment_audit_id,
            'identity_evidence_ref', p_identity_evidence_ref, 'proofing_operator_ref', p_proofing_operator_ref,
            'approving_operator_ref', p_approving_operator_ref));
    result.code := 'HELD';
    result.hold_id := p_hold_id;
    result.occurred_at := now_at;
    RETURN result;
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_api.hold_initial_admin_activation(bigint, bigint, uuid, uuid, uuid, uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.hold_initial_admin_activation(bigint, bigint, uuid, uuid, uuid, uuid, uuid, uuid) TO faceaccess_activation_approval;
ALTER FUNCTION faceaccess_api.hold_initial_admin_activation(bigint, bigint, uuid, uuid, uuid, uuid, uuid, uuid) OWNER TO faceaccess_activation_approval_owner;

CREATE FUNCTION faceaccess_api.get_initial_admin_activation_hold_status(p_organization_id bigint, p_user_id bigint, p_hold_id uuid)
RETURNS faceaccess_api.initial_admin_activation_result
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET row_security = on SET lock_timeout = '5s' AS $body$
DECLARE
    result faceaccess_api.initial_admin_activation_result;

BEGIN
    result.code := 'DENIED';
    PERFORM faceaccess_auth_internal.enter_activation(p_organization_id, p_hold_id);
    SELECT hold_id, occurred_at INTO result.hold_id, result.occurred_at
      FROM faceaccess_auth_internal.read_initial_admin_hold(p_organization_id, p_user_id, p_hold_id);
    IF FOUND THEN result.code := 'HELD'; END IF;
    RETURN result;
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_api.get_initial_admin_activation_hold_status(bigint, bigint, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.get_initial_admin_activation_hold_status(bigint, bigint, uuid) TO faceaccess_activation_approval;
ALTER FUNCTION faceaccess_api.get_initial_admin_activation_hold_status(bigint, bigint, uuid) OWNER TO faceaccess_activation_approval_owner;

CREATE FUNCTION faceaccess_auth_internal.activation_lock_deadline(p_failures integer, p_now timestamptz)
RETURNS timestamptz LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $body$
    SELECT CASE WHEN p_failures >= 5
        THEN p_now + make_interval(secs => least(900, 30 * (1 << (least(p_failures, 10) - 5))))
        END;
$body$;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.activation_lock_deadline(integer, timestamptz) TO faceaccess_activation_password_result_owner, faceaccess_activation_totp_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_activation_approval_owner,
    faceaccess_activation_password_lookup_owner,
    faceaccess_activation_password_result_owner,
    faceaccess_activation_totp_owner,
    faceaccess_activation_finalize_owner;

CREATE FUNCTION faceaccess_api.claim_initial_admin_password(p_organization_id bigint, p_flow_id uuid, p_handle_digest bytea)
RETURNS faceaccess_api.initial_admin_activation_result
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET row_security = on SET lock_timeout = '5s' AS $body$
DECLARE
    result faceaccess_api.initial_admin_activation_result;
    flow record;
    now_at timestamptz;
    new_claim uuid;
    deadline timestamptz;
    verifier text;
    locked timestamptz;
BEGIN
    result.code := 'DENIED';
    PERFORM faceaccess_auth_internal.enter_activation(p_organization_id, p_flow_id);
    SELECT organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id,
           password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref,
           identity_evidence_ref, proofing_operator_ref, approving_operator_ref, state, version,
           factor_credential_id, created_at, expires_at, identity_verified_at, password_verified_at,
           password_valid_until, challenge_attempts, password_attempts, totp_attempts, claim_id, claim_kind,
           claim_expires_at, closed_at,
           close_reason, handle_digest
      INTO flow
      FROM faceaccess_auth_internal.initial_admin_activation_flow
     WHERE organization_id = p_organization_id AND flow_id = p_flow_id;
    IF NOT FOUND OR flow.state <> 'PASSWORD_PENDING' OR NOT faceaccess_auth_internal.activation_digest(p_handle_digest) OR flow.handle_digest IS DISTINCT FROM p_handle_digest THEN RETURN result; END IF;
    IF NOT faceaccess_auth_internal.assert_initial_activation_subject(p_organization_id, flow.user_id, flow.role_id,
        flow.provisioning_audit_id, flow.password_enrollment_audit_id, flow.password_credential_id,
        flow.binding_mode, flow.password_input_profile, flow.legacy_provenance_ref, flow.factor_credential_id) THEN RETURN result; END IF;
    SELECT secret_hash, locked_until INTO verifier, locked
      FROM faceaccess.user_credential WHERE organization_id = p_organization_id AND user_id = flow.user_id AND credential_id = flow.password_credential_id;
    IF NOT FOUND THEN RETURN result; END IF;
    now_at := clock_timestamp();
    IF NOT (now_at < flow.expires_at) OR locked > now_at THEN RETURN result; END IF;
    IF flow.claim_id IS NOT NULL THEN
        IF flow.claim_expires_at > now_at THEN result.code := 'BUSY'; END IF;
        RETURN result;
    END IF;
    IF flow.password_attempts >= 5 OR NOT faceaccess_auth_internal.activation_budget(p_organization_id, flow.user_id, 'PASSWORD', now_at) THEN RETURN result; END IF;
    new_claim := gen_random_uuid();
    deadline := least(flow.expires_at, now_at + interval '30 seconds');
    UPDATE faceaccess_auth_internal.initial_admin_activation_flow
        SET claim_id = new_claim, claim_kind = 'PASSWORD', claim_expires_at = deadline,
            password_attempts = password_attempts + 1, version = version + 1
        WHERE organization_id = p_organization_id AND flow_id = p_flow_id AND version = flow.version;
    IF NOT FOUND THEN RAISE EXCEPTION 'Activation flow changed'; END IF;
    PERFORM faceaccess_auth_internal.write_activation_audit(p_organization_id, flow.user_id, p_flow_id,
        'initial_admin_activation_claimed', 'SUCCESS', now_at,
        jsonb_build_object('version', flow.version + 1, 'claim_id', new_claim, 'claim_kind', 'PASSWORD'));
    result.code := 'CLAIMED';
    result.state := flow.state;
    result.version := flow.version + 1;
    result.expires_at := flow.expires_at;
    result.claim_id := new_claim;
    result.claim_expires_at := deadline;
    result.user_id := flow.user_id;
    result.password_credential_id := flow.password_credential_id;
    result.password_input_profile := flow.password_input_profile;
    result.secret_hash := verifier;
    RETURN result;
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_api.claim_initial_admin_password(bigint, uuid, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.claim_initial_admin_password(bigint, uuid, bytea) TO faceaccess_admin_password_verifier;
ALTER FUNCTION faceaccess_api.claim_initial_admin_password(bigint, uuid, bytea) OWNER TO faceaccess_activation_password_lookup_owner;

CREATE FUNCTION faceaccess_api.record_initial_admin_password_verified(p_organization_id bigint, p_flow_id uuid, p_handle_digest bytea, p_version bigint, p_claim_id uuid, p_password_credential_id bigint, p_next_handle_digest bytea)
RETURNS faceaccess_api.initial_admin_activation_result
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET row_security = on SET lock_timeout = '5s' AS $body$
DECLARE
    result faceaccess_api.initial_admin_activation_result;
    flow record;
    now_at timestamptz;
BEGIN
    result.code := 'DENIED';
    PERFORM faceaccess_auth_internal.enter_activation(p_organization_id, p_flow_id);
    SELECT organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id,
           password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref,
           identity_evidence_ref, proofing_operator_ref, approving_operator_ref, state, version,
           factor_credential_id, created_at, expires_at, identity_verified_at, password_verified_at,
           password_valid_until, challenge_attempts, password_attempts, totp_attempts, claim_id, claim_kind,
           claim_expires_at, closed_at,
           close_reason, handle_digest
      INTO flow
      FROM faceaccess_auth_internal.initial_admin_activation_flow
     WHERE organization_id = p_organization_id AND flow_id = p_flow_id;
    IF NOT FOUND OR flow.state <> 'PASSWORD_PENDING' OR NOT faceaccess_auth_internal.activation_digest(p_handle_digest) OR flow.handle_digest IS DISTINCT FROM p_handle_digest THEN RETURN result; END IF;
    IF NOT faceaccess_auth_internal.assert_initial_activation_subject(p_organization_id, flow.user_id, flow.role_id,
        flow.provisioning_audit_id, flow.password_enrollment_audit_id, flow.password_credential_id,
        flow.binding_mode, flow.password_input_profile, flow.legacy_provenance_ref, flow.factor_credential_id) THEN RETURN result; END IF;
    now_at := clock_timestamp();
    IF (now_at < flow.expires_at AND flow.claim_kind = 'PASSWORD' AND flow.claim_id = p_claim_id
        AND flow.version = p_version AND flow.claim_expires_at > now_at) IS NOT TRUE THEN RETURN result; END IF;
    IF p_password_credential_id IS DISTINCT FROM flow.password_credential_id
       OR NOT faceaccess_auth_internal.activation_digest(p_next_handle_digest) OR p_next_handle_digest = p_handle_digest THEN RETURN result; END IF;
    UPDATE faceaccess.user_credential SET failed_attempts = 0, locked_until = NULL, last_used_at = now_at
        WHERE organization_id = p_organization_id AND user_id = flow.user_id AND credential_id = flow.password_credential_id AND (locked_until IS NULL OR locked_until <= now_at);
    IF NOT FOUND THEN RETURN result; END IF;
    UPDATE faceaccess_auth_internal.initial_admin_activation_flow
        SET state = 'PASSWORD_VERIFIED', handle_digest = p_next_handle_digest, password_verified_at = now_at,
            password_valid_until = least(flow.expires_at, now_at + interval '5 minutes'), claim_id = NULL, claim_kind = NULL, claim_expires_at = NULL, version = version + 1
        WHERE organization_id = p_organization_id AND flow_id = p_flow_id AND version = flow.version;
    IF NOT FOUND THEN RAISE EXCEPTION 'Activation flow changed'; END IF;
    PERFORM faceaccess_auth_internal.write_activation_audit(p_organization_id, flow.user_id, p_flow_id,
        'initial_admin_activation_password_verified', 'SUCCESS', now_at,
        jsonb_build_object('version', flow.version + 1, 'claim_id', p_claim_id, 'password_credential_id', flow.password_credential_id));
    result.code := 'ADVANCED';
    result.state := 'PASSWORD_VERIFIED';
    result.version := flow.version + 1;
    result.expires_at := flow.expires_at;
    RETURN result;
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_api.record_initial_admin_password_verified(bigint, uuid, bytea, bigint, uuid, bigint, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.record_initial_admin_password_verified(bigint, uuid, bytea, bigint, uuid, bigint, bytea) TO faceaccess_admin_password_verifier;
ALTER FUNCTION faceaccess_api.record_initial_admin_password_verified(bigint, uuid, bytea, bigint, uuid, bigint, bytea) OWNER TO faceaccess_activation_password_result_owner;

CREATE FUNCTION faceaccess_api.record_initial_admin_password_failure(p_organization_id bigint, p_flow_id uuid, p_handle_digest bytea, p_version bigint, p_claim_id uuid, p_password_credential_id bigint, p_reason text)
RETURNS faceaccess_api.initial_admin_activation_result
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET row_security = on SET lock_timeout = '5s' AS $body$
DECLARE
    result faceaccess_api.initial_admin_activation_result;
    flow record;
    now_at timestamptz;
    reason text;
BEGIN
    result.code := 'DENIED';
    PERFORM faceaccess_auth_internal.enter_activation(p_organization_id, p_flow_id);
    SELECT organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id,
           password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref,
           identity_evidence_ref, proofing_operator_ref, approving_operator_ref, state, version,
           factor_credential_id, created_at, expires_at, identity_verified_at, password_verified_at,
           password_valid_until, challenge_attempts, password_attempts, totp_attempts, claim_id, claim_kind,
           claim_expires_at, closed_at,
           close_reason, handle_digest
      INTO flow
      FROM faceaccess_auth_internal.initial_admin_activation_flow
     WHERE organization_id = p_organization_id AND flow_id = p_flow_id;
    IF NOT FOUND OR flow.state <> 'PASSWORD_PENDING' OR NOT faceaccess_auth_internal.activation_digest(p_handle_digest) OR flow.handle_digest IS DISTINCT FROM p_handle_digest THEN RETURN result; END IF;
    IF NOT faceaccess_auth_internal.assert_initial_activation_subject(p_organization_id, flow.user_id, flow.role_id,
        flow.provisioning_audit_id, flow.password_enrollment_audit_id, flow.password_credential_id,
        flow.binding_mode, flow.password_input_profile, flow.legacy_provenance_ref, flow.factor_credential_id) THEN RETURN result; END IF;
    now_at := clock_timestamp();
    IF (now_at < flow.expires_at AND flow.claim_kind = 'PASSWORD' AND flow.claim_id = p_claim_id
        AND flow.version = p_version AND flow.claim_expires_at > now_at) IS NOT TRUE THEN RETURN result; END IF;
    IF p_password_credential_id IS DISTINCT FROM flow.password_credential_id
       OR (p_reason IN ('BAD_PASSWORD', 'VERIFIER_UNAVAILABLE')) IS NOT TRUE THEN RETURN result; END IF;
    IF p_reason = 'BAD_PASSWORD' THEN
        UPDATE faceaccess.user_credential SET failed_attempts = least(failed_attempts, 9) + 1,
            locked_until = faceaccess_auth_internal.activation_lock_deadline(least(failed_attempts, 9) + 1, now_at)
            WHERE organization_id = p_organization_id AND user_id = flow.user_id AND credential_id = flow.password_credential_id AND (locked_until IS NULL OR locked_until <= now_at);
        IF NOT FOUND THEN RETURN result; END IF;
    END IF;
    IF p_reason = 'VERIFIER_UNAVAILABLE' OR flow.password_attempts >= 5 OR NOT
        faceaccess_auth_internal.activation_budget(p_organization_id, flow.user_id, 'PASSWORD', now_at) THEN
        reason := CASE WHEN p_reason = 'VERIFIER_UNAVAILABLE' THEN p_reason ELSE 'ATTEMPT_LIMIT' END;
        UPDATE faceaccess_auth_internal.initial_admin_activation_flow
        SET state = 'CANCELLED', closed_at = now_at, close_reason = reason,
            handle_digest = NULL, claim_id = NULL, claim_kind = NULL, claim_expires_at = NULL, version = version + 1
        WHERE organization_id = p_organization_id AND flow_id = p_flow_id AND version = flow.version;
    IF NOT FOUND THEN RAISE EXCEPTION 'Activation flow changed'; END IF;
        PERFORM faceaccess_auth_internal.write_activation_audit(p_organization_id, flow.user_id, p_flow_id,
        'initial_admin_activation_closed', 'SUCCESS', now_at,
        jsonb_build_object('version', flow.version + 1, 'state', 'CANCELLED', 'reason', reason,
            'operator_ref', NULL, 'evidence_ref', NULL));
    ELSE
        UPDATE faceaccess_auth_internal.initial_admin_activation_flow
        SET claim_id = NULL, claim_kind = NULL, claim_expires_at = NULL, version = version + 1
        WHERE organization_id = p_organization_id AND flow_id = p_flow_id AND version = flow.version;
    IF NOT FOUND THEN RAISE EXCEPTION 'Activation flow changed'; END IF;
    END IF;
    PERFORM faceaccess_auth_internal.write_activation_audit(p_organization_id, flow.user_id, p_flow_id,
        'initial_admin_activation_failed', CASE WHEN p_reason = 'VERIFIER_UNAVAILABLE' THEN 'FAILURE' ELSE 'DENIED' END, now_at,
        jsonb_build_object('version', flow.version + 1, 'phase', 'PASSWORD', 'reason', p_reason, 'claim_id', p_claim_id));
    RETURN result;
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_api.record_initial_admin_password_failure(bigint, uuid, bytea, bigint, uuid, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.record_initial_admin_password_failure(bigint, uuid, bytea, bigint, uuid, bigint, text) TO faceaccess_admin_password_verifier;
ALTER FUNCTION faceaccess_api.record_initial_admin_password_failure(bigint, uuid, bytea, bigint, uuid, bigint, text) OWNER TO faceaccess_activation_password_result_owner;

CREATE FUNCTION faceaccess_api.claim_initial_admin_totp_setup(p_organization_id bigint, p_flow_id uuid, p_handle_digest bytea)
RETURNS faceaccess_api.initial_admin_activation_result
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET row_security = on SET lock_timeout = '5s' AS $body$
DECLARE
    result faceaccess_api.initial_admin_activation_result;
    flow record;
    now_at timestamptz;
    new_claim uuid;
    deadline timestamptz;
BEGIN
    result.code := 'DENIED';
    PERFORM faceaccess_auth_internal.enter_activation(p_organization_id, p_flow_id);
    SELECT organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id,
           password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref,
           identity_evidence_ref, proofing_operator_ref, approving_operator_ref, state, version,
           factor_credential_id, created_at, expires_at, identity_verified_at, password_verified_at,
           password_valid_until, challenge_attempts, password_attempts, totp_attempts, claim_id, claim_kind,
           claim_expires_at, closed_at,
           close_reason, handle_digest
      INTO flow
      FROM faceaccess_auth_internal.initial_admin_activation_flow
     WHERE organization_id = p_organization_id AND flow_id = p_flow_id;
    IF NOT FOUND OR flow.state <> 'PASSWORD_VERIFIED' OR NOT faceaccess_auth_internal.activation_digest(p_handle_digest) OR flow.handle_digest IS DISTINCT FROM p_handle_digest THEN RETURN result; END IF;
    IF NOT faceaccess_auth_internal.assert_initial_activation_subject(p_organization_id, flow.user_id, flow.role_id,
        flow.provisioning_audit_id, flow.password_enrollment_audit_id, flow.password_credential_id,
        flow.binding_mode, flow.password_input_profile, flow.legacy_provenance_ref, flow.factor_credential_id) THEN RETURN result; END IF;
    now_at := clock_timestamp();
    IF (now_at < flow.expires_at AND now_at < flow.password_valid_until) IS NOT TRUE THEN RETURN result; END IF;
    IF flow.claim_id IS NOT NULL THEN
        IF flow.claim_expires_at > now_at THEN result.code := 'BUSY'; END IF;
        RETURN result;
    END IF;
    new_claim := gen_random_uuid();
    deadline := least(flow.expires_at, flow.password_valid_until, now_at + interval '30 seconds');
    UPDATE faceaccess_auth_internal.initial_admin_activation_flow
        SET claim_id = new_claim, claim_kind = 'TOTP_SETUP', claim_expires_at = deadline, version = version + 1
        WHERE organization_id = p_organization_id AND flow_id = p_flow_id AND version = flow.version;
    IF NOT FOUND THEN RAISE EXCEPTION 'Activation flow changed'; END IF;
    PERFORM faceaccess_auth_internal.write_activation_audit(p_organization_id, flow.user_id, p_flow_id,
        'initial_admin_activation_claimed', 'SUCCESS', now_at,
        jsonb_build_object('version', flow.version + 1, 'claim_id', new_claim, 'claim_kind', 'TOTP_SETUP'));
    result.code := 'CLAIMED';
    result.state := flow.state;
    result.version := flow.version + 1;
    result.expires_at := flow.expires_at;
    result.claim_id := new_claim;
    result.claim_expires_at := deadline;
    result.user_id := flow.user_id;
    result.password_credential_id := flow.password_credential_id;
    RETURN result;
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_api.claim_initial_admin_totp_setup(bigint, uuid, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.claim_initial_admin_totp_setup(bigint, uuid, bytea) TO faceaccess_admin_mfa_verifier;
ALTER FUNCTION faceaccess_api.claim_initial_admin_totp_setup(bigint, uuid, bytea) OWNER TO faceaccess_activation_totp_owner;

CREATE FUNCTION faceaccess_api.claim_initial_admin_totp_verification(p_organization_id bigint, p_flow_id uuid, p_handle_digest bytea)
RETURNS faceaccess_api.initial_admin_activation_result
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET row_security = on SET lock_timeout = '5s' AS $body$
DECLARE
    result faceaccess_api.initial_admin_activation_result;
    flow record;
    now_at timestamptz;
    new_claim uuid;
    deadline timestamptz;
    factor record;
BEGIN
    result.code := 'DENIED';
    PERFORM faceaccess_auth_internal.enter_activation(p_organization_id, p_flow_id);
    SELECT organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id,
           password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref,
           identity_evidence_ref, proofing_operator_ref, approving_operator_ref, state, version,
           factor_credential_id, created_at, expires_at, identity_verified_at, password_verified_at,
           password_valid_until, challenge_attempts, password_attempts, totp_attempts, claim_id, claim_kind,
           claim_expires_at, closed_at,
           close_reason, handle_digest
      INTO flow
      FROM faceaccess_auth_internal.initial_admin_activation_flow
     WHERE organization_id = p_organization_id AND flow_id = p_flow_id;
    IF NOT FOUND OR flow.state <> 'TOTP_PENDING' OR NOT faceaccess_auth_internal.activation_digest(p_handle_digest) OR flow.handle_digest IS DISTINCT FROM p_handle_digest THEN RETURN result; END IF;
    IF NOT faceaccess_auth_internal.assert_initial_activation_subject(p_organization_id, flow.user_id, flow.role_id,
        flow.provisioning_audit_id, flow.password_enrollment_audit_id, flow.password_credential_id,
        flow.binding_mode, flow.password_input_profile, flow.legacy_provenance_ref, flow.factor_credential_id) THEN RETURN result; END IF;
    SELECT mfa_factor_id, mfa_secret_encrypted, mfa_key_ref, locked_until INTO factor
      FROM faceaccess.user_credential WHERE organization_id = p_organization_id AND user_id = flow.user_id AND credential_id = flow.factor_credential_id AND revoked_at IS NULL;
    IF NOT FOUND THEN RETURN result; END IF;
    now_at := clock_timestamp();
    IF (now_at < flow.expires_at AND now_at < flow.password_valid_until) IS NOT TRUE OR factor.locked_until > now_at THEN RETURN result; END IF;
    IF flow.claim_id IS NOT NULL THEN
        IF flow.claim_expires_at > now_at THEN result.code := 'BUSY'; END IF;
        RETURN result;
    END IF;
    IF flow.totp_attempts >= 5 OR NOT faceaccess_auth_internal.activation_budget(p_organization_id, flow.user_id, 'TOTP_VERIFY', now_at) THEN RETURN result; END IF;
    new_claim := gen_random_uuid();
    deadline := least(flow.expires_at, flow.password_valid_until, now_at + interval '30 seconds');
    UPDATE faceaccess_auth_internal.initial_admin_activation_flow
        SET claim_id = new_claim, claim_kind = 'TOTP_VERIFY', claim_expires_at = deadline,
            totp_attempts = totp_attempts + 1, version = version + 1
        WHERE organization_id = p_organization_id AND flow_id = p_flow_id AND version = flow.version;
    IF NOT FOUND THEN RAISE EXCEPTION 'Activation flow changed'; END IF;
    PERFORM faceaccess_auth_internal.write_activation_audit(p_organization_id, flow.user_id, p_flow_id,
        'initial_admin_activation_claimed', 'SUCCESS', now_at,
        jsonb_build_object('version', flow.version + 1, 'claim_id', new_claim, 'claim_kind', 'TOTP_VERIFY'));
    result.code := 'CLAIMED';
    result.state := flow.state;
    result.version := flow.version + 1;
    result.expires_at := flow.expires_at;
    result.claim_id := new_claim;
    result.claim_expires_at := deadline;
    result.user_id := flow.user_id;
    result.password_credential_id := flow.password_credential_id;
    result.factor_credential_id := flow.factor_credential_id;
    result.mfa_factor_id := factor.mfa_factor_id;
    result.mfa_secret_encrypted := factor.mfa_secret_encrypted;
    result.mfa_key_ref := factor.mfa_key_ref;
    result.server_time := now_at;
    RETURN result;
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_api.claim_initial_admin_totp_verification(bigint, uuid, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.claim_initial_admin_totp_verification(bigint, uuid, bytea) TO faceaccess_admin_mfa_verifier;
ALTER FUNCTION faceaccess_api.claim_initial_admin_totp_verification(bigint, uuid, bytea) OWNER TO faceaccess_activation_totp_owner;

CREATE FUNCTION faceaccess_api.store_initial_admin_totp(p_organization_id bigint, p_flow_id uuid, p_handle_digest bytea, p_version bigint, p_claim_id uuid, p_mfa_factor_id uuid, p_mfa_secret_encrypted bytea, p_mfa_key_ref text)
RETURNS faceaccess_api.initial_admin_activation_result
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET row_security = on SET lock_timeout = '5s' AS $body$
DECLARE
    result faceaccess_api.initial_admin_activation_result;
    flow record;
    now_at timestamptz;
    pending_id bigint;
BEGIN
    result.code := 'DENIED';
    PERFORM faceaccess_auth_internal.enter_activation(p_organization_id, p_flow_id);
    SELECT organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id,
           password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref,
           identity_evidence_ref, proofing_operator_ref, approving_operator_ref, state, version,
           factor_credential_id, created_at, expires_at, identity_verified_at, password_verified_at,
           password_valid_until, challenge_attempts, password_attempts, totp_attempts, claim_id, claim_kind,
           claim_expires_at, closed_at,
           close_reason, handle_digest
      INTO flow
      FROM faceaccess_auth_internal.initial_admin_activation_flow
     WHERE organization_id = p_organization_id AND flow_id = p_flow_id;
    IF NOT FOUND OR flow.state <> 'PASSWORD_VERIFIED' OR NOT faceaccess_auth_internal.activation_digest(p_handle_digest) OR flow.handle_digest IS DISTINCT FROM p_handle_digest THEN RETURN result; END IF;
    IF NOT faceaccess_auth_internal.assert_initial_activation_subject(p_organization_id, flow.user_id, flow.role_id,
        flow.provisioning_audit_id, flow.password_enrollment_audit_id, flow.password_credential_id,
        flow.binding_mode, flow.password_input_profile, flow.legacy_provenance_ref, flow.factor_credential_id) THEN RETURN result; END IF;
    now_at := clock_timestamp();
    IF (now_at < flow.expires_at AND now_at < flow.password_valid_until AND flow.claim_kind = 'TOTP_SETUP' AND flow.claim_id = p_claim_id
        AND flow.version = p_version AND flow.claim_expires_at > now_at) IS NOT TRUE THEN RETURN result; END IF;
    IF p_mfa_factor_id IS NULL OR p_mfa_factor_id = '00000000-0000-0000-0000-000000000000'
       OR NOT faceaccess_auth_internal.activation_envelope(p_mfa_secret_encrypted, p_mfa_key_ref) THEN RETURN result; END IF;
    INSERT INTO faceaccess.user_credential
        (organization_id, user_id, credential_type, mfa_factor_id, mfa_secret_encrypted, mfa_key_ref, created_at, expires_at)
    VALUES (p_organization_id, flow.user_id, 'TOTP', p_mfa_factor_id, p_mfa_secret_encrypted, p_mfa_key_ref, now_at, flow.password_valid_until)
    RETURNING credential_id INTO pending_id;
    UPDATE faceaccess_auth_internal.initial_admin_activation_flow
        SET state = 'TOTP_PENDING', factor_credential_id = pending_id, claim_id = NULL, claim_kind = NULL, claim_expires_at = NULL, version = version + 1
        WHERE organization_id = p_organization_id AND flow_id = p_flow_id AND version = flow.version;
    IF NOT FOUND THEN RAISE EXCEPTION 'Activation flow changed'; END IF;
    PERFORM faceaccess_auth_internal.write_activation_audit(p_organization_id, flow.user_id, p_flow_id,
        'initial_admin_activation_totp_started', 'SUCCESS', now_at,
        jsonb_build_object('version', flow.version + 1, 'claim_id', p_claim_id, 'factor_credential_id', pending_id, 'mfa_factor_id', p_mfa_factor_id));
    result.code := 'ADVANCED';
    result.state := 'TOTP_PENDING';
    result.version := flow.version + 1;
    result.expires_at := flow.expires_at;
    result.factor_credential_id := pending_id;
    result.mfa_factor_id := p_mfa_factor_id;
    RETURN result;
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_api.store_initial_admin_totp(bigint, uuid, bytea, bigint, uuid, uuid, bytea, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.store_initial_admin_totp(bigint, uuid, bytea, bigint, uuid, uuid, bytea, text) TO faceaccess_admin_mfa_verifier;
ALTER FUNCTION faceaccess_api.store_initial_admin_totp(bigint, uuid, bytea, bigint, uuid, uuid, bytea, text) OWNER TO faceaccess_activation_totp_owner;

CREATE FUNCTION faceaccess_api.record_initial_admin_totp_failure(p_organization_id bigint, p_flow_id uuid, p_handle_digest bytea, p_version bigint, p_claim_id uuid, p_factor_credential_id bigint, p_mfa_factor_id uuid, p_reason text)
RETURNS faceaccess_api.initial_admin_activation_result
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET row_security = on SET lock_timeout = '5s' AS $body$
DECLARE
    result faceaccess_api.initial_admin_activation_result;
    flow record;
    now_at timestamptz;
    reason text;
BEGIN
    result.code := 'DENIED';
    PERFORM faceaccess_auth_internal.enter_activation(p_organization_id, p_flow_id);
    SELECT organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id,
           password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref,
           identity_evidence_ref, proofing_operator_ref, approving_operator_ref, state, version,
           factor_credential_id, created_at, expires_at, identity_verified_at, password_verified_at,
           password_valid_until, challenge_attempts, password_attempts, totp_attempts, claim_id, claim_kind,
           claim_expires_at, closed_at,
           close_reason, handle_digest
      INTO flow
      FROM faceaccess_auth_internal.initial_admin_activation_flow
     WHERE organization_id = p_organization_id AND flow_id = p_flow_id;
    IF NOT FOUND OR NOT faceaccess_auth_internal.activation_digest(p_handle_digest) OR flow.handle_digest IS DISTINCT FROM p_handle_digest OR NOT faceaccess_auth_internal.assert_initial_activation_subject(p_organization_id, flow.user_id, flow.role_id,
        flow.provisioning_audit_id, flow.password_enrollment_audit_id, flow.password_credential_id,
        flow.binding_mode, flow.password_input_profile, flow.legacy_provenance_ref, flow.factor_credential_id) THEN RETURN result; END IF;
    now_at := clock_timestamp();
    IF (now_at < flow.expires_at AND now_at < flow.password_valid_until AND flow.claim_id = p_claim_id AND flow.version = p_version
        AND flow.claim_expires_at > now_at AND p_reason IN ('BAD_TOTP', 'VERIFIER_UNAVAILABLE')) IS NOT TRUE THEN
        RETURN result;
    END IF;
    IF flow.claim_kind = 'TOTP_SETUP' AND p_reason = 'VERIFIER_UNAVAILABLE'
       AND p_factor_credential_id IS NULL AND p_mfa_factor_id IS NULL THEN
        NULL;
    ELSIF (flow.claim_kind = 'TOTP_VERIFY' AND p_factor_credential_id = flow.factor_credential_id
        AND EXISTS (SELECT FROM faceaccess.user_credential
            WHERE organization_id = p_organization_id AND user_id = flow.user_id AND credential_id = flow.factor_credential_id AND mfa_factor_id = p_mfa_factor_id AND revoked_at IS NULL)) IS TRUE THEN
        IF p_reason = 'BAD_TOTP' THEN
            UPDATE faceaccess.user_credential SET failed_attempts = least(failed_attempts, 9) + 1,
                locked_until = faceaccess_auth_internal.activation_lock_deadline(least(failed_attempts, 9) + 1, now_at)
            WHERE organization_id = p_organization_id AND user_id = flow.user_id AND credential_id = flow.factor_credential_id AND mfa_factor_id = p_mfa_factor_id
                AND (locked_until IS NULL OR locked_until <= now_at);
            IF NOT FOUND THEN RETURN result; END IF;
        END IF;
    ELSE RETURN result; END IF;
    IF p_reason = 'VERIFIER_UNAVAILABLE' OR flow.totp_attempts >= 5 OR NOT
        faceaccess_auth_internal.activation_budget(p_organization_id, flow.user_id, 'TOTP_VERIFY', now_at) THEN
        reason := CASE WHEN p_reason = 'VERIFIER_UNAVAILABLE' THEN p_reason ELSE 'ATTEMPT_LIMIT' END;
        UPDATE faceaccess_auth_internal.initial_admin_activation_flow
        SET state = 'CANCELLED', closed_at = now_at, close_reason = reason,
            handle_digest = NULL, claim_id = NULL, claim_kind = NULL, claim_expires_at = NULL, version = version + 1
        WHERE organization_id = p_organization_id AND flow_id = p_flow_id AND version = flow.version;
    IF NOT FOUND THEN RAISE EXCEPTION 'Activation flow changed'; END IF;
        PERFORM faceaccess_auth_internal.write_activation_audit(p_organization_id, flow.user_id, p_flow_id,
        'initial_admin_activation_closed', 'SUCCESS', now_at,
        jsonb_build_object('version', flow.version + 1, 'state', 'CANCELLED', 'reason', reason,
            'operator_ref', NULL, 'evidence_ref', NULL));
    ELSE
        UPDATE faceaccess_auth_internal.initial_admin_activation_flow
        SET claim_id = NULL, claim_kind = NULL, claim_expires_at = NULL, version = version + 1
        WHERE organization_id = p_organization_id AND flow_id = p_flow_id AND version = flow.version;
    IF NOT FOUND THEN RAISE EXCEPTION 'Activation flow changed'; END IF;
    END IF;
    PERFORM faceaccess_auth_internal.write_activation_audit(p_organization_id, flow.user_id, p_flow_id,
        'initial_admin_activation_failed', CASE WHEN p_reason = 'VERIFIER_UNAVAILABLE' THEN 'FAILURE' ELSE 'DENIED' END, now_at,
        jsonb_build_object('version', flow.version + 1, 'phase', flow.claim_kind, 'reason', p_reason, 'claim_id', p_claim_id));
    RETURN result;
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_api.record_initial_admin_totp_failure(bigint, uuid, bytea, bigint, uuid, bigint, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.record_initial_admin_totp_failure(bigint, uuid, bytea, bigint, uuid, bigint, uuid, text) TO faceaccess_admin_mfa_verifier;
ALTER FUNCTION faceaccess_api.record_initial_admin_totp_failure(bigint, uuid, bytea, bigint, uuid, bigint, uuid, text) OWNER TO faceaccess_activation_totp_owner;

CREATE FUNCTION faceaccess_api.confirm_totp_and_activate_initial_admin(p_organization_id bigint, p_flow_id uuid, p_handle_digest bytea, p_version bigint, p_claim_id uuid, p_factor_credential_id bigint, p_mfa_factor_id uuid, p_envelope_fingerprint bytea, p_mfa_key_ref text, p_accepted_counter bigint)
RETURNS faceaccess_api.initial_admin_activation_result
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET row_security = on SET lock_timeout = '5s' AS $body$
DECLARE
    result faceaccess_api.initial_admin_activation_result;
    flow record;
    now_at timestamptz;
    factor record;
    current_counter bigint;
BEGIN
    result.code := 'DENIED';
    PERFORM faceaccess_auth_internal.enter_activation(p_organization_id, p_flow_id);
    SELECT organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id,
           password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref,
           identity_evidence_ref, proofing_operator_ref, approving_operator_ref, state, version,
           factor_credential_id, created_at, expires_at, identity_verified_at, password_verified_at,
           password_valid_until, challenge_attempts, password_attempts, totp_attempts, claim_id, claim_kind,
           claim_expires_at, closed_at,
           close_reason, handle_digest
      INTO flow
      FROM faceaccess_auth_internal.initial_admin_activation_flow
     WHERE organization_id = p_organization_id AND flow_id = p_flow_id;
    IF NOT FOUND OR flow.state <> 'TOTP_PENDING' OR NOT faceaccess_auth_internal.activation_digest(p_handle_digest) OR flow.handle_digest IS DISTINCT FROM p_handle_digest THEN RETURN result; END IF;
    PERFORM user_id FROM faceaccess.app_user WHERE organization_id = p_organization_id
        AND user_id = flow.user_id AND role_id = flow.role_id AND NOT is_active AND deleted_at IS NULL FOR UPDATE;
    IF NOT FOUND THEN RETURN result; END IF;
    PERFORM version FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE organization_id = p_organization_id AND flow_id = p_flow_id FOR UPDATE;
    IF NOT FOUND OR NOT faceaccess_auth_internal.assert_initial_activation_subject(p_organization_id, flow.user_id, flow.role_id,
        flow.provisioning_audit_id, flow.password_enrollment_audit_id, flow.password_credential_id,
        flow.binding_mode, flow.password_input_profile, flow.legacy_provenance_ref, flow.factor_credential_id) THEN RETURN result; END IF;
    SELECT mfa_factor_id, mfa_secret_encrypted, mfa_key_ref, locked_until INTO factor
        FROM faceaccess.user_credential WHERE organization_id = p_organization_id AND user_id = flow.user_id AND credential_id = flow.factor_credential_id
          AND revoked_at IS NULL AND mfa_enrolled_at IS NULL AND mfa_last_counter IS NULL FOR UPDATE;
    IF NOT FOUND OR NOT faceaccess_auth_internal.assert_initial_activation_subject(p_organization_id, flow.user_id, flow.role_id,
        flow.provisioning_audit_id, flow.password_enrollment_audit_id, flow.password_credential_id,
        flow.binding_mode, flow.password_input_profile, flow.legacy_provenance_ref, flow.factor_credential_id) THEN
        RETURN result;
    END IF;
    now_at := clock_timestamp();
    current_counter := floor(extract(epoch FROM now_at) / 30)::bigint;
    IF (now_at < flow.expires_at AND now_at < flow.password_valid_until AND flow.claim_kind = 'TOTP_VERIFY' AND flow.claim_id = p_claim_id
        AND flow.version = p_version AND flow.claim_expires_at > now_at) IS NOT TRUE
       OR (p_factor_credential_id = flow.factor_credential_id AND p_mfa_factor_id = factor.mfa_factor_id
        AND faceaccess_auth_internal.activation_digest(p_envelope_fingerprint) AND p_envelope_fingerprint = sha256(factor.mfa_secret_encrypted)
        AND p_mfa_key_ref = factor.mfa_key_ref AND p_accepted_counter >= 0
        AND p_accepted_counter BETWEEN current_counter - 1 AND current_counter
        AND (factor.locked_until IS NULL OR factor.locked_until <= now_at)) IS NOT TRUE THEN RETURN result; END IF;
    UPDATE faceaccess.user_credential SET mfa_enrolled_at = now_at, mfa_last_counter = p_accepted_counter,
        last_used_at = now_at, expires_at = NULL, failed_attempts = 0, locked_until = NULL
        WHERE organization_id = p_organization_id AND user_id = flow.user_id AND credential_id = p_factor_credential_id AND mfa_factor_id = p_mfa_factor_id
           AND revoked_at IS NULL AND mfa_enrolled_at IS NULL AND mfa_last_counter IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'Pending activation factor changed'; END IF;
    UPDATE faceaccess.app_user SET is_active = true, updated_at = now_at WHERE organization_id = p_organization_id
        AND user_id = flow.user_id AND role_id = flow.role_id AND NOT is_active AND deleted_at IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'Activation subject changed'; END IF;
    UPDATE faceaccess_auth_internal.initial_admin_activation_flow
        SET state = 'ACTIVATED', closed_at = now_at, close_reason = 'ACTIVATED',
            handle_digest = NULL, claim_id = NULL, claim_kind = NULL, claim_expires_at = NULL, version = version + 1
        WHERE organization_id = p_organization_id AND flow_id = p_flow_id AND version = flow.version;
    IF NOT FOUND THEN RAISE EXCEPTION 'Activation flow changed'; END IF;
    PERFORM faceaccess_auth_internal.write_activation_audit(p_organization_id, flow.user_id, p_flow_id,
        'initial_admin_activated', 'SUCCESS', now_at,
        jsonb_build_object('version', flow.version + 1, 'claim_id', p_claim_id, 'password_credential_id', flow.password_credential_id,
            'factor_credential_id', p_factor_credential_id, 'mfa_factor_id', p_mfa_factor_id, 'accepted_counter', p_accepted_counter,
            'provisioning_audit_id', flow.provisioning_audit_id, 'password_enrollment_audit_id', flow.password_enrollment_audit_id));
    result.code := 'ACTIVATED';
    result.state := 'ACTIVATED';
    result.version := flow.version + 1;
    result.expires_at := flow.expires_at;
    RETURN result;
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_api.confirm_totp_and_activate_initial_admin(bigint, uuid, bytea, bigint, uuid, bigint, uuid, bytea, text, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.confirm_totp_and_activate_initial_admin(bigint, uuid, bytea, bigint, uuid, bigint, uuid, bytea, text, bigint) TO faceaccess_admin_mfa_verifier;
ALTER FUNCTION faceaccess_api.confirm_totp_and_activate_initial_admin(bigint, uuid, bytea, bigint, uuid, bigint, uuid, bytea, text, bigint) OWNER TO faceaccess_activation_finalize_owner;

CREATE FUNCTION faceaccess_api.revoke_closed_pending_totp(p_organization_id bigint, p_flow_id uuid)
RETURNS faceaccess_api.initial_admin_activation_result
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET row_security = on SET lock_timeout = '5s' AS $body$
DECLARE
    result faceaccess_api.initial_admin_activation_result;
    flow record;
    now_at timestamptz;
    factor record;
BEGIN
    result.code := 'DENIED';
    PERFORM faceaccess_auth_internal.enter_activation(p_organization_id, p_flow_id);
    SELECT organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id,
           password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref,
           identity_evidence_ref, proofing_operator_ref, approving_operator_ref, state, version,
           factor_credential_id, created_at, expires_at, identity_verified_at, password_verified_at,
           password_valid_until, challenge_attempts, password_attempts, totp_attempts, claim_id, claim_kind,
           claim_expires_at, closed_at,
           close_reason
      INTO flow
      FROM faceaccess_auth_internal.initial_admin_activation_flow
     WHERE organization_id = p_organization_id AND flow_id = p_flow_id;
    IF NOT FOUND OR flow.state NOT IN ('CANCELLED', 'EXPIRED') THEN RETURN result; END IF;
    IF flow.factor_credential_id IS NULL THEN result.code := 'NO_FACTOR'; RETURN result; END IF;
    SELECT mfa_factor_id, revoked_at INTO factor FROM faceaccess.user_credential
        WHERE organization_id = p_organization_id AND user_id = flow.user_id AND credential_id = flow.factor_credential_id AND mfa_enrolled_at IS NULL AND mfa_last_counter IS NULL;
    IF NOT FOUND THEN RETURN result; END IF;
    IF factor.revoked_at IS NOT NULL THEN result.code := 'ALREADY_REVOKED'; RETURN result; END IF;
    now_at := clock_timestamp();
    UPDATE faceaccess.user_credential SET revoked_at = now_at
        WHERE organization_id = p_organization_id AND user_id = flow.user_id AND credential_id = flow.factor_credential_id AND revoked_at IS NULL AND mfa_enrolled_at IS NULL AND mfa_last_counter IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'Pending activation factor changed'; END IF;
    PERFORM faceaccess_auth_internal.write_activation_audit(p_organization_id, flow.user_id, p_flow_id,
        'initial_admin_activation_factor_revoked', 'SUCCESS', now_at,
        jsonb_build_object('factor_credential_id', flow.factor_credential_id, 'mfa_factor_id', factor.mfa_factor_id, 'reason', flow.close_reason));
    result.code := 'REVOKED';
    result.state := flow.state;
    result.version := flow.version;
    result.expires_at := flow.expires_at;
    RETURN result;
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_api.revoke_closed_pending_totp(bigint, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.revoke_closed_pending_totp(bigint, uuid) TO faceaccess_admin_mfa_verifier;
ALTER FUNCTION faceaccess_api.revoke_closed_pending_totp(bigint, uuid) OWNER TO faceaccess_activation_totp_owner;

REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_activation_approval_owner,
    faceaccess_activation_password_lookup_owner,
    faceaccess_activation_password_result_owner,
    faceaccess_activation_totp_owner,
    faceaccess_activation_finalize_owner;

-- Preserve the 0008 API, grants and one-time checks while recording exact new credential provenance.
GRANT SELECT (credential_id) ON faceaccess.user_credential TO faceaccess_enrollment_owner;
GRANT USAGE, CREATE ON SCHEMA faceaccess_api TO faceaccess_enrollment_owner;
SET LOCAL ROLE faceaccess_enrollment_owner;
CREATE OR REPLACE FUNCTION faceaccess_api.enroll_initial_admin_password(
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
    new_credential_id bigint;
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
    VALUES (p_organization_id, p_user_id, 'PASSWORD', p_password_hash)
    RETURNING credential_id INTO new_credential_id;

    INSERT INTO faceaccess.audit_log
        (organization_id, actor_type, action, target_type, target_id, outcome, occurred_at, request_id, metadata)
    VALUES (p_organization_id, 'SYSTEM', 'initial_admin_password_enrolled', 'app_user', p_user_id,
        'SUCCESS', clock_timestamp(), p_approval_id,
        jsonb_build_object('database_principal', session_user, 'provisioning_request_id', p_provisioning_request_id,
            'password_credential_id', new_credential_id, 'password_input_profile', 'UTF8_NFC_V1'));
END;
$enroll$;
SET LOCAL ROLE faceaccess_owner;
REVOKE USAGE, CREATE ON SCHEMA faceaccess_api FROM faceaccess_enrollment_owner;
