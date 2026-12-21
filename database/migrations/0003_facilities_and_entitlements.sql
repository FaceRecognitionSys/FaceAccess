CREATE TABLE faceaccess.location (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    location_id bigint GENERATED ALWAYS AS IDENTITY,
    name varchar(100) NOT NULL,
    address varchar(255) NOT NULL,
    time_zone text NOT NULL,
    is_active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, location_id),
    UNIQUE (organization_id, name)
);

CREATE TABLE faceaccess.zone (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    zone_id bigint GENERATED ALWAYS AS IDENTITY,
    location_id bigint NOT NULL,
    name varchar(100) NOT NULL,
    description varchar(255),
    is_active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, zone_id),
    UNIQUE (organization_id, location_id, name),
    CONSTRAINT zone_location_fk FOREIGN KEY (organization_id, location_id)
        REFERENCES faceaccess.location (organization_id, location_id) ON DELETE RESTRICT
);

CREATE TABLE faceaccess.access_point (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    access_point_id bigint GENERATED ALWAYS AS IDENTITY,
    zone_id bigint NOT NULL,
    name varchar(100) NOT NULL,
    type varchar(30) NOT NULL,
    status varchar(30) NOT NULL DEFAULT 'UNKNOWN',
    is_active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, access_point_id),
    UNIQUE (organization_id, zone_id, name),
    CONSTRAINT access_point_zone_fk FOREIGN KEY (organization_id, zone_id)
        REFERENCES faceaccess.zone (organization_id, zone_id) ON DELETE RESTRICT,
    CONSTRAINT access_point_type CHECK (type IN ('DOOR', 'GATE', 'TURNSTILE')),
    CONSTRAINT access_point_status CHECK (status IN ('UNKNOWN', 'OPEN', 'CLOSED', 'OPENING', 'CLOSING', 'FAULT'))
);

CREATE TABLE faceaccess.device (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    device_id bigint GENERATED ALWAYS AS IDENTITY,
    access_point_id bigint NOT NULL,
    name varchar(100) NOT NULL,
    device_type varchar(30) NOT NULL,
    serial_number varchar(100),
    firmware_version varchar(50),
    certificate_fingerprint bytea UNIQUE,
    status varchar(20) NOT NULL DEFAULT 'UNKNOWN',
    is_active boolean NOT NULL DEFAULT true,
    last_seen_at timestamptz,
    registered_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at timestamptz,
    PRIMARY KEY (organization_id, device_id),
    UNIQUE (organization_id, serial_number),
    UNIQUE (organization_id, device_id, access_point_id),
    CONSTRAINT device_access_point_fk FOREIGN KEY (organization_id, access_point_id)
        REFERENCES faceaccess.access_point (organization_id, access_point_id) ON DELETE RESTRICT,
    CONSTRAINT device_fingerprint_length CHECK (
        certificate_fingerprint IS NULL OR octet_length(certificate_fingerprint) = 32
    ),
    CONSTRAINT device_type CHECK (
        device_type IN ('TERMINAL', 'CAMERA', 'GATE_CONTROLLER', 'OBSTACLE_SENSOR', 'PASSAGE_SENSOR')
    ),
    CONSTRAINT device_status CHECK (status IN ('UNKNOWN', 'ONLINE', 'OFFLINE', 'FAULT')),
    CONSTRAINT device_revocation CHECK (revoked_at IS NULL OR (NOT is_active AND revoked_at > registered_at))
);

CREATE TABLE faceaccess.access_plan (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    plan_id bigint GENERATED ALWAYS AS IDENTITY,
    name varchar(100) NOT NULL,
    description varchar(255),
    duration_days integer,
    price numeric(10,2),
    currency_code char(3),
    is_active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    PRIMARY KEY (organization_id, plan_id),
    UNIQUE (organization_id, name),
    CONSTRAINT access_plan_duration CHECK (duration_days IS NULL OR duration_days > 0),
    CONSTRAINT access_plan_price CHECK (price IS NULL OR (price >= 0 AND price <> 'NaN'::numeric)),
    CONSTRAINT access_plan_price_currency CHECK ((price IS NULL) = (currency_code IS NULL)),
    CONSTRAINT access_plan_deleted_inactive CHECK (deleted_at IS NULL OR NOT is_active)
);

CREATE TABLE faceaccess.user_access_plan (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    user_access_plan_id bigint GENERATED ALWAYS AS IDENTITY,
    user_id bigint NOT NULL,
    plan_id bigint NOT NULL,
    start_at timestamptz NOT NULL,
    end_at timestamptz,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    assigned_by bigint,
    assigned_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, user_access_plan_id),
    CONSTRAINT user_access_plan_user_fk FOREIGN KEY (organization_id, user_id)
        REFERENCES faceaccess.app_user (organization_id, user_id) ON DELETE CASCADE,
    CONSTRAINT user_access_plan_plan_fk FOREIGN KEY (organization_id, plan_id)
        REFERENCES faceaccess.access_plan (organization_id, plan_id) ON DELETE RESTRICT,
    CONSTRAINT user_access_plan_actor_fk FOREIGN KEY (organization_id, assigned_by)
        REFERENCES faceaccess.app_user (organization_id, user_id) ON DELETE SET NULL (assigned_by),
    CONSTRAINT user_access_plan_status CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
    CONSTRAINT user_access_plan_dates CHECK (end_at IS NULL OR end_at > start_at),
    -- 0001 verifies btree_gist in public. Qualify its bigint operator class
    -- because the migration runner uses pg_catalog as its search path.
    CONSTRAINT user_access_plan_no_overlap EXCLUDE USING gist (
        organization_id public.gist_int8_ops WITH =,
        user_id public.gist_int8_ops WITH =,
        plan_id public.gist_int8_ops WITH =,
        tstzrange(start_at, end_at, '[)') WITH &&
    ) WHERE (status <> 'REVOKED')
);

CREATE TABLE faceaccess.permission (
    organization_id bigint NOT NULL REFERENCES faceaccess.organization ON DELETE RESTRICT,
    permission_id bigint GENERATED ALWAYS AS IDENTITY,
    user_id bigint,
    plan_id bigint,
    zone_id bigint NOT NULL,
    start_at timestamptz,
    end_at timestamptz,
    start_time time without time zone,
    end_time time without time zone,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    granted_by bigint,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, permission_id),
    CONSTRAINT permission_user_fk FOREIGN KEY (organization_id, user_id)
        REFERENCES faceaccess.app_user (organization_id, user_id) ON DELETE CASCADE,
    CONSTRAINT permission_plan_fk FOREIGN KEY (organization_id, plan_id)
        REFERENCES faceaccess.access_plan (organization_id, plan_id) ON DELETE RESTRICT,
    CONSTRAINT permission_zone_fk FOREIGN KEY (organization_id, zone_id)
        REFERENCES faceaccess.zone (organization_id, zone_id) ON DELETE RESTRICT,
    CONSTRAINT permission_actor_fk FOREIGN KEY (organization_id, granted_by)
        REFERENCES faceaccess.app_user (organization_id, user_id) ON DELETE SET NULL (granted_by),
    CONSTRAINT permission_scope_xor CHECK ((user_id IS NOT NULL) <> (plan_id IS NOT NULL)),
    CONSTRAINT permission_status CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
    CONSTRAINT permission_dates CHECK (start_at IS NULL OR end_at IS NULL OR end_at > start_at),
    CONSTRAINT permission_daily_times CHECK (
        (start_time IS NULL AND end_time IS NULL)
        OR (start_time IS NOT NULL AND end_time IS NOT NULL AND start_time <> end_time
            AND start_time < time '24:00' AND end_time < time '24:00')
    )
);

CREATE INDEX location_tenant_active_idx ON faceaccess.location (organization_id, is_active);
-- The zone and access point name constraints already index the parent FK prefixes.
CREATE INDEX device_tenant_point_idx ON faceaccess.device (organization_id, access_point_id);
CREATE INDEX user_access_plan_tenant_user_term_idx
    ON faceaccess.user_access_plan (organization_id, user_id, status, start_at, end_at);
CREATE INDEX user_access_plan_tenant_status_end_idx ON faceaccess.user_access_plan (organization_id, status, end_at);
CREATE INDEX user_access_plan_tenant_plan_idx ON faceaccess.user_access_plan (organization_id, plan_id);
CREATE INDEX user_access_plan_tenant_actor_idx ON faceaccess.user_access_plan (organization_id, assigned_by);
CREATE INDEX permission_tenant_user_zone_idx ON faceaccess.permission (organization_id, user_id, zone_id);
CREATE INDEX permission_tenant_plan_zone_idx ON faceaccess.permission (organization_id, plan_id, zone_id);
CREATE INDEX permission_tenant_zone_idx ON faceaccess.permission (organization_id, zone_id);
CREATE INDEX permission_tenant_actor_idx ON faceaccess.permission (organization_id, granted_by);

CREATE TRIGGER location_immutable_identity BEFORE UPDATE ON faceaccess.location
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.location_id)
        IS DISTINCT FROM (NEW.organization_id, NEW.location_id))
    EXECUTE FUNCTION faceaccess.reject_identity_change();
CREATE TRIGGER zone_immutable_identity BEFORE UPDATE ON faceaccess.zone
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.zone_id, OLD.location_id)
        IS DISTINCT FROM (NEW.organization_id, NEW.zone_id, NEW.location_id))
    EXECUTE FUNCTION faceaccess.reject_identity_change();
CREATE TRIGGER access_point_immutable_identity BEFORE UPDATE ON faceaccess.access_point
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.access_point_id, OLD.zone_id)
        IS DISTINCT FROM (NEW.organization_id, NEW.access_point_id, NEW.zone_id))
    EXECUTE FUNCTION faceaccess.reject_identity_change();
CREATE TRIGGER device_immutable_identity BEFORE UPDATE ON faceaccess.device
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.device_id, OLD.access_point_id)
        IS DISTINCT FROM (NEW.organization_id, NEW.device_id, NEW.access_point_id))
    EXECUTE FUNCTION faceaccess.reject_identity_change();
CREATE TRIGGER access_plan_immutable_identity BEFORE UPDATE ON faceaccess.access_plan
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.plan_id)
        IS DISTINCT FROM (NEW.organization_id, NEW.plan_id))
    EXECUTE FUNCTION faceaccess.reject_identity_change();
CREATE TRIGGER user_access_plan_immutable_identity BEFORE UPDATE ON faceaccess.user_access_plan
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.user_access_plan_id, OLD.user_id, OLD.plan_id)
        IS DISTINCT FROM (NEW.organization_id, NEW.user_access_plan_id, NEW.user_id, NEW.plan_id))
    EXECUTE FUNCTION faceaccess.reject_identity_change();
CREATE TRIGGER permission_immutable_identity BEFORE UPDATE ON faceaccess.permission
    FOR EACH ROW WHEN ((OLD.organization_id, OLD.permission_id, OLD.user_id, OLD.plan_id)
        IS DISTINCT FROM (NEW.organization_id, NEW.permission_id, NEW.user_id, NEW.plan_id))
    EXECUTE FUNCTION faceaccess.reject_identity_change();

REVOKE ALL ON TABLE faceaccess.location, faceaccess.zone, faceaccess.access_point, faceaccess.device,
    faceaccess.access_plan, faceaccess.user_access_plan, faceaccess.permission
    FROM PUBLIC, faceaccess_runtime, faceaccess_authentication, faceaccess_provisioning,
    faceaccess_notification, faceaccess_retention;
REVOKE ALL ON SEQUENCE faceaccess.location_location_id_seq, faceaccess.zone_zone_id_seq,
    faceaccess.access_point_access_point_id_seq, faceaccess.device_device_id_seq, faceaccess.access_plan_plan_id_seq,
    faceaccess.user_access_plan_user_access_plan_id_seq, faceaccess.permission_permission_id_seq
    FROM PUBLIC, faceaccess_runtime, faceaccess_authentication, faceaccess_provisioning,
    faceaccess_notification, faceaccess_retention;
