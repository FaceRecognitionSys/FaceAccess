CREATE TABLE faceaccess.notification_preference (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    preference_id bigint GENERATED ALWAYS AS IDENTITY,
    user_id bigint NOT NULL,
    channel varchar(20) NOT NULL,
    event_type varchar(40) NOT NULL,
    is_enabled boolean NOT NULL DEFAULT false,
    opt_in_at timestamptz,
    opt_out_at timestamptz,
    consent_revision bigint NOT NULL DEFAULT 0,
    policy_version varchar(50),
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, preference_id),
    UNIQUE (organization_id, user_id, channel, event_type),
    CONSTRAINT notification_preference_channel CHECK (channel IN ('EMAIL', 'WHATSAPP')),
    CONSTRAINT notification_preference_event CHECK (event_type IN (
        'SUBSCRIPTION_EXPIRING', 'SUBSCRIPTION_EXPIRED', 'SUBSCRIPTION_RENEWED',
        'ACCESS_GRANTED', 'ACCESS_DENIED', 'SUSPICIOUS_ACCESS', 'SPOOFING_DETECTED', 'GATE_FAULT'
    )),
    CONSTRAINT notification_preference_user_fk FOREIGN KEY (organization_id, user_id)
        REFERENCES faceaccess.app_user (organization_id, user_id) ON DELETE CASCADE,
    CONSTRAINT notification_preference_revision CHECK (consent_revision >= 0),
    CONSTRAINT notification_preference_opt_in CHECK (
        NOT is_enabled OR (
            opt_in_at IS NOT NULL AND policy_version IS NOT NULL
            AND (opt_out_at IS NULL OR opt_in_at > opt_out_at)
        )
    )
);

CREATE TABLE faceaccess.notification (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    notification_id bigint GENERATED ALWAYS AS IDENTITY,
    user_id bigint,
    user_access_plan_id bigint,
    access_log_id bigint,
    gate_event_id bigint,
    channel varchar(20) NOT NULL,
    event_type varchar(40) NOT NULL,
    template_key varchar(100),
    consent_revision bigint NOT NULL,
    event_at timestamptz NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'PENDING',
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    sent_at timestamptz,
    delivered_at timestamptz,
    cancelled_at timestamptz,
    provider_route varchar(100),
    provider_message_id varchar(255),
    attempt_count integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz,
    claimed_until timestamptz,
    claim_id uuid,
    idempotency_key varchar(255) NOT NULL,
    last_error_code varchar(80),
    PRIMARY KEY (organization_id, notification_id),
    UNIQUE (organization_id, idempotency_key),
    UNIQUE (organization_id, notification_id, channel, provider_route),
    CONSTRAINT notification_user_fk FOREIGN KEY (organization_id, user_id)
        REFERENCES faceaccess.app_user (organization_id, user_id) ON DELETE SET NULL (user_id),
    CONSTRAINT notification_preference_fk FOREIGN KEY (organization_id, user_id, channel, event_type)
        REFERENCES faceaccess.notification_preference (organization_id, user_id, channel, event_type) ON DELETE RESTRICT,
    CONSTRAINT notification_subscription_fk FOREIGN KEY (organization_id, user_access_plan_id)
        REFERENCES faceaccess.user_access_plan (organization_id, user_access_plan_id) ON DELETE SET NULL (user_access_plan_id),
    CONSTRAINT notification_access_log_fk FOREIGN KEY (organization_id, access_log_id)
        REFERENCES faceaccess.access_log (organization_id, access_log_id) ON DELETE SET NULL (access_log_id),
    CONSTRAINT notification_gate_event_fk FOREIGN KEY (organization_id, gate_event_id)
        REFERENCES faceaccess.gate_event (organization_id, gate_event_id) ON DELETE SET NULL (gate_event_id),
    CONSTRAINT notification_channel CHECK (channel IN ('EMAIL', 'WHATSAPP')),
    CONSTRAINT notification_event CHECK (event_type IN (
        'SUBSCRIPTION_EXPIRING', 'SUBSCRIPTION_EXPIRED', 'SUBSCRIPTION_RENEWED',
        'ACCESS_GRANTED', 'ACCESS_DENIED', 'SUSPICIOUS_ACCESS', 'SPOOFING_DETECTED', 'GATE_FAULT'
    )),
    CONSTRAINT notification_status CHECK (status IN ('PENDING', 'PROCESSING', 'RETRY', 'SENT', 'DELIVERED', 'FAILED', 'CANCELLED')),
    CONSTRAINT notification_counters CHECK (attempt_count >= 0 AND consent_revision >= 0),
    CONSTRAINT notification_source CHECK (
        num_nonnulls(user_access_plan_id, access_log_id, gate_event_id) <= 1
        AND (user_access_plan_id IS NULL OR event_type IN ('SUBSCRIPTION_EXPIRING', 'SUBSCRIPTION_EXPIRED', 'SUBSCRIPTION_RENEWED'))
        AND (access_log_id IS NULL OR event_type IN ('ACCESS_GRANTED', 'ACCESS_DENIED', 'SUSPICIOUS_ACCESS', 'SPOOFING_DETECTED'))
        AND (gate_event_id IS NULL OR event_type = 'GATE_FAULT')
        AND (status NOT IN ('PENDING', 'PROCESSING', 'RETRY') OR (
            user_id IS NOT NULL AND num_nonnulls(user_access_plan_id, access_log_id, gate_event_id) = 1
        ))
    ),
    CONSTRAINT notification_provider_route CHECK (provider_message_id IS NULL OR provider_route IS NOT NULL),
    CONSTRAINT notification_claim CHECK (
        (status = 'PROCESSING' AND claim_id IS NOT NULL AND claimed_until IS NOT NULL AND claimed_until > created_at)
        OR (status <> 'PROCESSING' AND claim_id IS NULL AND claimed_until IS NULL)
    ),
    CONSTRAINT notification_retry_schedule CHECK (
        (status IN ('PENDING', 'RETRY') AND next_attempt_at IS NOT NULL AND next_attempt_at >= created_at)
        OR (status NOT IN ('PENDING', 'RETRY') AND next_attempt_at IS NULL)
    ),
    CONSTRAINT notification_delivery_times CHECK (
        (sent_at IS NULL OR sent_at >= created_at)
        AND (status NOT IN ('SENT', 'DELIVERED') OR sent_at IS NOT NULL)
        AND (delivered_at IS NULL OR (sent_at IS NOT NULL AND delivered_at >= sent_at))
        AND (status <> 'DELIVERED' OR delivered_at IS NOT NULL)
        AND (cancelled_at IS NULL OR cancelled_at >= created_at)
        AND ((status = 'CANCELLED') = (cancelled_at IS NOT NULL))
    )
);

CREATE TABLE faceaccess.notification_delivery_event (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    delivery_event_id bigint GENERATED ALWAYS AS IDENTITY,
    notification_id bigint NOT NULL,
    channel varchar(20) NOT NULL,
    provider_route varchar(100) NOT NULL,
    provider_event_key varchar(255) NOT NULL,
    delivery_status varchar(30) NOT NULL,
    occurred_at timestamptz,
    received_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    error_code varchar(80),
    PRIMARY KEY (organization_id, delivery_event_id),
    CONSTRAINT delivery_event_receipt_unique UNIQUE (organization_id, channel, provider_route, provider_event_key),
    CONSTRAINT delivery_event_notification_fk FOREIGN KEY (organization_id, notification_id, channel, provider_route)
        REFERENCES faceaccess.notification (organization_id, notification_id, channel, provider_route) ON DELETE CASCADE,
    CONSTRAINT delivery_event_channel CHECK (channel IN ('EMAIL', 'WHATSAPP')),
    CONSTRAINT delivery_event_status CHECK (delivery_status IN ('ACCEPTED', 'SENT', 'DELIVERED', 'READ', 'FAILED', 'BOUNCED', 'OTHER'))
);

CREATE UNIQUE INDEX notification_provider_message_idx ON faceaccess.notification (channel, provider_route, provider_message_id)
    WHERE provider_route IS NOT NULL AND provider_message_id IS NOT NULL;
CREATE INDEX notification_tenant_due_idx ON faceaccess.notification (organization_id, status, next_attempt_at)
    WHERE status IN ('PENDING', 'RETRY');
CREATE INDEX notification_tenant_user_created_idx ON faceaccess.notification (organization_id, user_id, created_at);
CREATE INDEX notification_tenant_preference_idx ON faceaccess.notification (organization_id, user_id, channel, event_type);
CREATE INDEX notification_tenant_subscription_idx ON faceaccess.notification (organization_id, user_access_plan_id);
CREATE INDEX notification_tenant_access_log_idx ON faceaccess.notification (organization_id, access_log_id);
CREATE INDEX notification_tenant_gate_event_idx ON faceaccess.notification (organization_id, gate_event_id);
CREATE INDEX delivery_event_tenant_notification_idx
    ON faceaccess.notification_delivery_event (organization_id, notification_id, channel, provider_route);

CREATE TRIGGER notification_preference_immutable_identity BEFORE UPDATE ON faceaccess.notification_preference
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.preference_id, OLD.user_id, OLD.channel, OLD.event_type)
        IS DISTINCT FROM (NEW.organization_id, NEW.preference_id, NEW.user_id, NEW.channel, NEW.event_type))
    EXECUTE FUNCTION faceaccess.reject_identity_change();
-- Preserve the enqueue-time consent snapshot and permit historical detachment only.
CREATE TRIGGER notification_immutable_identity BEFORE UPDATE ON faceaccess.notification
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.notification_id, OLD.channel, OLD.event_type,
        OLD.consent_revision, OLD.event_at, OLD.idempotency_key)
        IS DISTINCT FROM (NEW.organization_id, NEW.notification_id, NEW.channel, NEW.event_type,
        NEW.consent_revision, NEW.event_at, NEW.idempotency_key)
        OR (NEW.user_id IS NOT NULL AND NEW.user_id IS DISTINCT FROM OLD.user_id)
        OR (NEW.user_access_plan_id IS NOT NULL AND NEW.user_access_plan_id IS DISTINCT FROM OLD.user_access_plan_id)
        OR (NEW.access_log_id IS NOT NULL AND NEW.access_log_id IS DISTINCT FROM OLD.access_log_id)
        OR (NEW.gate_event_id IS NOT NULL AND NEW.gate_event_id IS DISTINCT FROM OLD.gate_event_id))
    EXECUTE FUNCTION faceaccess.reject_identity_change();
CREATE TRIGGER delivery_event_immutable_identity BEFORE UPDATE ON faceaccess.notification_delivery_event
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.delivery_event_id, OLD.notification_id, OLD.channel,
        OLD.provider_route, OLD.provider_event_key) IS DISTINCT FROM (NEW.organization_id,
        NEW.delivery_event_id, NEW.notification_id, NEW.channel, NEW.provider_route, NEW.provider_event_key))
    EXECUTE FUNCTION faceaccess.reject_identity_change();

-- Rechecking consent and verified contact, validating source semantics, and
-- cancelling queued work stay in the transaction-controlled worker routines.
REVOKE ALL ON TABLE faceaccess.notification_preference, faceaccess.notification, faceaccess.notification_delivery_event
    FROM PUBLIC, faceaccess_runtime, faceaccess_authentication, faceaccess_provisioning,
    faceaccess_notification, faceaccess_retention;
REVOKE ALL ON SEQUENCE faceaccess.notification_preference_preference_id_seq, faceaccess.notification_notification_id_seq,
    faceaccess.notification_delivery_event_delivery_event_id_seq
    FROM PUBLIC, faceaccess_runtime, faceaccess_authentication, faceaccess_provisioning,
    faceaccess_notification, faceaccess_retention;
