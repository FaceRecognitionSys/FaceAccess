CREATE TABLE faceaccess.biometric_consent (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    consent_id bigint GENERATED ALWAYS AS IDENTITY,
    user_id bigint,
    policy_version varchar(50) NOT NULL,
    policy_document_hash bytea NOT NULL,
    purpose varchar(100) NOT NULL,
    collection_method varchar(50) NOT NULL,
    granted_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at timestamptz,
    withdrawn_at timestamptz,
    withdrawal_reason varchar(100),
    recorded_by bigint,
    PRIMARY KEY (organization_id, consent_id),
    UNIQUE (organization_id, consent_id, user_id),
    CONSTRAINT biometric_consent_user_fk FOREIGN KEY (organization_id, user_id)
        REFERENCES faceaccess.app_user (organization_id, user_id) ON DELETE SET NULL (user_id),
    CONSTRAINT biometric_consent_actor_fk FOREIGN KEY (organization_id, recorded_by)
        REFERENCES faceaccess.app_user (organization_id, user_id) ON DELETE SET NULL (recorded_by),
    CONSTRAINT biometric_consent_hash_length CHECK (octet_length(policy_document_hash) = 32),
    CONSTRAINT biometric_consent_dates CHECK (
        (expires_at IS NULL OR expires_at > granted_at)
        AND (withdrawn_at IS NULL OR withdrawn_at >= granted_at)
    ),
    CONSTRAINT biometric_consent_withdrawal_reason CHECK (withdrawal_reason IS NULL OR withdrawn_at IS NOT NULL),
    CONSTRAINT biometric_consent_anonymous_closed CHECK (user_id IS NOT NULL OR withdrawn_at IS NOT NULL)
);

CREATE TABLE faceaccess.face_data (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    face_data_id bigint GENERATED ALWAYS AS IDENTITY,
    user_id bigint NOT NULL,
    consent_id bigint NOT NULL,
    embedding_encrypted bytea NOT NULL,
    encryption_key_ref text NOT NULL,
    encryption_version smallint NOT NULL,
    model_name varchar(100) NOT NULL,
    model_version varchar(100) NOT NULL,
    embedding_dimension integer NOT NULL,
    template_revision bigint NOT NULL DEFAULT 1,
    quality_score real,
    registered_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamptz NOT NULL,
    is_active boolean NOT NULL DEFAULT true,
    PRIMARY KEY (organization_id, face_data_id),
    CONSTRAINT face_data_user_fk FOREIGN KEY (organization_id, user_id)
        REFERENCES faceaccess.app_user (organization_id, user_id) ON DELETE CASCADE,
    CONSTRAINT face_data_consent_fk FOREIGN KEY (organization_id, consent_id, user_id)
        REFERENCES faceaccess.biometric_consent (organization_id, consent_id, user_id) ON DELETE RESTRICT,
    -- The recognition service encrypts and authenticates the envelope before it is stored.
    CONSTRAINT face_data_ciphertext CHECK (octet_length(embedding_encrypted) > 0),
    CONSTRAINT face_data_versions CHECK (encryption_version > 0 AND embedding_dimension > 0 AND template_revision > 0),
    CONSTRAINT face_data_dates CHECK (updated_at >= registered_at)
);

CREATE TABLE faceaccess.access_log (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    access_log_id bigint GENERATED ALWAYS AS IDENTITY,
    user_id bigint,
    access_point_id bigint NOT NULL,
    device_id bigint,
    request_id uuid NOT NULL,
    occurred_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    location_time_zone text NOT NULL,
    result varchar(20) NOT NULL,
    reason_code varchar(80),
    authentication_method varchar(30) NOT NULL,
    liveness_result varchar(20) NOT NULL,
    user_anonymized_at timestamptz,
    PRIMARY KEY (organization_id, access_log_id),
    UNIQUE (organization_id, request_id),
    UNIQUE (organization_id, access_log_id, access_point_id),
    CONSTRAINT access_log_user_fk FOREIGN KEY (organization_id, user_id)
        REFERENCES faceaccess.app_user (organization_id, user_id) ON DELETE SET NULL (user_id),
    CONSTRAINT access_log_access_point_fk FOREIGN KEY (organization_id, access_point_id)
        REFERENCES faceaccess.access_point (organization_id, access_point_id) ON DELETE RESTRICT,
    CONSTRAINT access_log_device_point_fk FOREIGN KEY (organization_id, device_id, access_point_id)
        REFERENCES faceaccess.device (organization_id, device_id, access_point_id) ON DELETE RESTRICT,
    CONSTRAINT access_log_result CHECK (result IN ('GRANTED', 'DENIED')),
    CONSTRAINT access_log_authentication_method CHECK (authentication_method IN ('FACE', 'PASSWORD', 'MANUAL', 'NONE')),
    CONSTRAINT access_log_liveness CHECK (
        liveness_result IN ('PASSED', 'FAILED', 'INCONCLUSIVE', 'NOT_APPLICABLE')
        AND (authentication_method = 'FACE' OR liveness_result = 'NOT_APPLICABLE')
        AND (result <> 'GRANTED' OR authentication_method <> 'FACE' OR liveness_result = 'PASSED')
    ),
    CONSTRAINT access_log_denial_reason CHECK (result <> 'DENIED' OR reason_code IS NOT NULL),
    CONSTRAINT access_log_anonymized_user CHECK (user_anonymized_at IS NULL OR user_id IS NULL)
);

CREATE TABLE faceaccess.gate_command (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    gate_command_id bigint GENERATED ALWAYS AS IDENTITY,
    access_point_id bigint NOT NULL,
    device_id bigint NOT NULL,
    access_log_id bigint,
    face_data_id bigint,
    biometric_consent_id bigint,
    face_template_revision bigint,
    password_credential_id bigint,
    operator_session_id bigint,
    requested_by bigint,
    command_id uuid NOT NULL,
    command_type varchar(20) NOT NULL,
    source varchar(20) NOT NULL,
    reason_code varchar(80),
    status varchar(20) NOT NULL DEFAULT 'PENDING',
    requested_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at timestamptz NOT NULL,
    acknowledged_at timestamptz,
    completed_at timestamptz,
    PRIMARY KEY (organization_id, gate_command_id),
    UNIQUE (organization_id, command_id),
    UNIQUE (organization_id, gate_command_id, access_point_id),
    CONSTRAINT gate_command_access_point_fk FOREIGN KEY (organization_id, access_point_id)
        REFERENCES faceaccess.access_point (organization_id, access_point_id) ON DELETE RESTRICT,
    CONSTRAINT gate_command_device_point_fk FOREIGN KEY (organization_id, device_id, access_point_id)
        REFERENCES faceaccess.device (organization_id, device_id, access_point_id) ON DELETE RESTRICT,
    CONSTRAINT gate_command_log_point_fk FOREIGN KEY (organization_id, access_log_id, access_point_id)
        REFERENCES faceaccess.access_log (organization_id, access_log_id, access_point_id) ON DELETE SET NULL (access_log_id),
    -- The dispatcher checks proof ownership, type, revision and validity under the authorization lock.
    CONSTRAINT gate_command_face_data_fk FOREIGN KEY (organization_id, face_data_id)
        REFERENCES faceaccess.face_data (organization_id, face_data_id) ON DELETE SET NULL (face_data_id),
    CONSTRAINT gate_command_consent_fk FOREIGN KEY (organization_id, biometric_consent_id)
        REFERENCES faceaccess.biometric_consent (organization_id, consent_id) ON DELETE SET NULL (biometric_consent_id),
    CONSTRAINT gate_command_password_fk FOREIGN KEY (organization_id, password_credential_id)
        REFERENCES faceaccess.user_credential (organization_id, credential_id) ON DELETE SET NULL (password_credential_id),
    CONSTRAINT gate_command_session_fk FOREIGN KEY (organization_id, operator_session_id)
        REFERENCES faceaccess.auth_session (organization_id, session_id) ON DELETE SET NULL (operator_session_id),
    CONSTRAINT gate_command_actor_fk FOREIGN KEY (organization_id, requested_by)
        REFERENCES faceaccess.app_user (organization_id, user_id) ON DELETE SET NULL (requested_by),
    CONSTRAINT gate_command_face_revision CHECK (face_template_revision IS NULL OR face_template_revision > 0),
    CONSTRAINT gate_command_type CHECK (command_type IN ('OPEN', 'CLOSE', 'STOP')),
    CONSTRAINT gate_command_source CHECK (source IN ('AUTOMATIC', 'MANUAL')),
    CONSTRAINT gate_command_status CHECK (status IN ('PENDING', 'ACKNOWLEDGED', 'COMPLETED', 'FAILED', 'CANCELLED', 'EXPIRED')),
    CONSTRAINT gate_command_dates CHECK (
        expires_at > requested_at
        AND (acknowledged_at IS NULL OR acknowledged_at >= requested_at)
        AND (completed_at IS NULL OR (completed_at >= requested_at
            AND (acknowledged_at IS NULL OR completed_at >= acknowledged_at)))
    )
);

CREATE TABLE faceaccess.gate_event (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    gate_event_id bigint GENERATED ALWAYS AS IDENTITY,
    access_point_id bigint NOT NULL,
    device_id bigint,
    gate_command_id bigint,
    event_id uuid NOT NULL,
    event_type varchar(40) NOT NULL,
    severity varchar(20) NOT NULL,
    occurred_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    error_code varchar(80),
    PRIMARY KEY (organization_id, gate_event_id),
    UNIQUE (organization_id, event_id),
    CONSTRAINT gate_event_access_point_fk FOREIGN KEY (organization_id, access_point_id)
        REFERENCES faceaccess.access_point (organization_id, access_point_id) ON DELETE RESTRICT,
    CONSTRAINT gate_event_device_point_fk FOREIGN KEY (organization_id, device_id, access_point_id)
        REFERENCES faceaccess.device (organization_id, device_id, access_point_id) ON DELETE RESTRICT,
    CONSTRAINT gate_event_command_point_fk FOREIGN KEY (organization_id, gate_command_id, access_point_id)
        REFERENCES faceaccess.gate_command (organization_id, gate_command_id, access_point_id)
        ON DELETE SET NULL (gate_command_id),
    CONSTRAINT gate_event_type CHECK (event_type IN (
        'GATE_OPENED', 'GATE_CLOSED', 'OBSTACLE_DETECTED', 'PASSAGE_DETECTED',
        'GATE_FAULT', 'DEVICE_OFFLINE', 'DEVICE_ONLINE', 'EMERGENCY_EGRESS'
    )),
    CONSTRAINT gate_event_severity CHECK (severity IN ('INFO', 'WARNING', 'CRITICAL'))
);

CREATE TABLE faceaccess.audit_log (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    audit_log_id bigint GENERATED ALWAYS AS IDENTITY,
    actor_user_id bigint,
    actor_type varchar(20) NOT NULL,
    action varchar(80) NOT NULL,
    target_type varchar(80) NOT NULL,
    target_id bigint,
    outcome varchar(20) NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    request_id uuid,
    ip_address inet,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (organization_id, audit_log_id),
    CONSTRAINT audit_log_actor_fk FOREIGN KEY (organization_id, actor_user_id)
        REFERENCES faceaccess.app_user (organization_id, user_id) ON DELETE SET NULL (actor_user_id),
    CONSTRAINT audit_log_actor_type CHECK (actor_type IN ('USER', 'SYSTEM', 'DEVICE')),
    CONSTRAINT audit_log_outcome CHECK (outcome IN ('SUCCESS', 'DENIED', 'FAILURE')),
    CONSTRAINT audit_log_metadata_object CHECK (jsonb_typeof(metadata) = 'object')
);

CREATE UNIQUE INDEX biometric_consent_one_open_idx
    ON faceaccess.biometric_consent (organization_id, user_id, purpose)
    WHERE user_id IS NOT NULL AND withdrawn_at IS NULL;
CREATE INDEX biometric_consent_tenant_user_withdrawal_idx
    ON faceaccess.biometric_consent (organization_id, user_id, withdrawn_at);
CREATE INDEX biometric_consent_tenant_actor_idx ON faceaccess.biometric_consent (organization_id, recorded_by);
CREATE INDEX face_data_tenant_user_active_idx ON faceaccess.face_data (organization_id, user_id, is_active);
CREATE INDEX face_data_tenant_consent_user_idx ON faceaccess.face_data (organization_id, consent_id, user_id);
CREATE INDEX access_log_tenant_time_idx ON faceaccess.access_log (organization_id, occurred_at DESC);
CREATE INDEX access_log_tenant_user_time_idx ON faceaccess.access_log (organization_id, user_id, occurred_at DESC);
CREATE INDEX access_log_tenant_point_time_idx ON faceaccess.access_log (organization_id, access_point_id, occurred_at DESC);
CREATE INDEX access_log_tenant_device_point_idx ON faceaccess.access_log (organization_id, device_id, access_point_id);
CREATE INDEX gate_command_tenant_point_time_idx ON faceaccess.gate_command (organization_id, access_point_id, requested_at);
CREATE INDEX gate_command_tenant_log_point_idx ON faceaccess.gate_command (organization_id, access_log_id, access_point_id);
CREATE INDEX gate_command_tenant_device_point_idx ON faceaccess.gate_command (organization_id, device_id, access_point_id);
CREATE INDEX gate_command_tenant_face_idx ON faceaccess.gate_command (organization_id, face_data_id);
CREATE INDEX gate_command_tenant_consent_idx ON faceaccess.gate_command (organization_id, biometric_consent_id);
CREATE INDEX gate_command_tenant_password_idx ON faceaccess.gate_command (organization_id, password_credential_id);
CREATE INDEX gate_command_tenant_session_idx ON faceaccess.gate_command (organization_id, operator_session_id);
CREATE INDEX gate_command_tenant_actor_idx ON faceaccess.gate_command (organization_id, requested_by);
CREATE INDEX gate_event_tenant_point_time_idx ON faceaccess.gate_event (organization_id, access_point_id, occurred_at);
CREATE INDEX gate_event_tenant_command_point_idx ON faceaccess.gate_event (organization_id, gate_command_id, access_point_id);
CREATE INDEX gate_event_tenant_device_point_idx ON faceaccess.gate_event (organization_id, device_id, access_point_id);
CREATE INDEX audit_log_tenant_time_idx ON faceaccess.audit_log (organization_id, occurred_at DESC);
CREATE INDEX audit_log_tenant_actor_idx ON faceaccess.audit_log (organization_id, actor_user_id);

-- Keep identities and historical ownership fixed, with nullable attribution
-- permitted to detach under the deletion/redaction workflow.
CREATE TRIGGER biometric_consent_immutable_identity BEFORE UPDATE ON faceaccess.biometric_consent
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.consent_id) IS DISTINCT FROM (NEW.organization_id, NEW.consent_id)
        OR (NEW.user_id IS NOT NULL AND OLD.user_id IS DISTINCT FROM NEW.user_id)
        OR (NEW.recorded_by IS NOT NULL AND OLD.recorded_by IS DISTINCT FROM NEW.recorded_by))
    EXECUTE FUNCTION faceaccess.reject_identity_change();
CREATE TRIGGER face_data_immutable_identity BEFORE UPDATE ON faceaccess.face_data
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.face_data_id, OLD.user_id, OLD.consent_id)
        IS DISTINCT FROM (NEW.organization_id, NEW.face_data_id, NEW.user_id, NEW.consent_id))
    EXECUTE FUNCTION faceaccess.reject_identity_change();
CREATE TRIGGER access_log_immutable_identity BEFORE UPDATE ON faceaccess.access_log
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.access_log_id, OLD.request_id, OLD.access_point_id, OLD.device_id)
        IS DISTINCT FROM (NEW.organization_id, NEW.access_log_id, NEW.request_id, NEW.access_point_id, NEW.device_id)
        OR (NEW.user_id IS NOT NULL AND OLD.user_id IS DISTINCT FROM NEW.user_id))
    EXECUTE FUNCTION faceaccess.reject_identity_change();
CREATE TRIGGER gate_command_immutable_identity BEFORE UPDATE ON faceaccess.gate_command
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.gate_command_id, OLD.command_id, OLD.access_point_id, OLD.device_id)
        IS DISTINCT FROM (NEW.organization_id, NEW.gate_command_id, NEW.command_id, NEW.access_point_id, NEW.device_id)
        OR (NEW.requested_by IS NOT NULL AND OLD.requested_by IS DISTINCT FROM NEW.requested_by))
    EXECUTE FUNCTION faceaccess.reject_identity_change();
CREATE TRIGGER gate_event_immutable_identity BEFORE UPDATE ON faceaccess.gate_event
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.gate_event_id, OLD.event_id, OLD.access_point_id, OLD.device_id)
        IS DISTINCT FROM (NEW.organization_id, NEW.gate_event_id, NEW.event_id, NEW.access_point_id, NEW.device_id))
    EXECUTE FUNCTION faceaccess.reject_identity_change();
CREATE TRIGGER audit_log_immutable_identity BEFORE UPDATE ON faceaccess.audit_log
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.audit_log_id) IS DISTINCT FROM (NEW.organization_id, NEW.audit_log_id)
        OR (NEW.actor_user_id IS NOT NULL AND OLD.actor_user_id IS DISTINCT FROM NEW.actor_user_id))
    EXECUTE FUNCTION faceaccess.reject_identity_change();

REVOKE ALL ON TABLE faceaccess.biometric_consent, faceaccess.face_data, faceaccess.access_log,
    faceaccess.gate_command, faceaccess.gate_event, faceaccess.audit_log
    FROM PUBLIC, faceaccess_runtime, faceaccess_authentication, faceaccess_provisioning,
    faceaccess_notification, faceaccess_retention;
REVOKE ALL ON SEQUENCE faceaccess.biometric_consent_consent_id_seq, faceaccess.face_data_face_data_id_seq,
    faceaccess.access_log_access_log_id_seq, faceaccess.gate_command_gate_command_id_seq,
    faceaccess.gate_event_gate_event_id_seq, faceaccess.audit_log_audit_log_id_seq
    FROM PUBLIC, faceaccess_runtime, faceaccess_authentication, faceaccess_provisioning,
    faceaccess_notification, faceaccess_retention;
