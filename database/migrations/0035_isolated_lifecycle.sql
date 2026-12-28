-- Explicitly selected disposable extension of the 0034 manifest.
DO $$
BEGIN
    IF current_database()<>'faceaccess_role_test' OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet
       OR inet_server_port()=5432 OR to_regnamespace('lifecycle') IS NULL THEN
        RAISE EXCEPTION 'Lifecycle rehearsal requires the disposable bootstrap';
    END IF;
END $$;
GRANT USAGE ON SCHEMA lifecycle TO fa121_transition,fa121_reader,fa121_gateway,fa121_supervisor;
GRANT USAGE,CREATE ON SCHEMA lifecycle TO fa121_transition_owner,fa121_reader_owner,
    fa121_gateway_owner,fa121_supervisor_owner;
GRANT USAGE ON SCHEMA faceaccess,faceaccess_auth_internal,faceaccess_api TO fa121_transition_owner,
    fa121_gateway_owner,fa121_supervisor_owner,fa121_reader_owner;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess.set_tenant_context(bigint)
    TO fa121_transition_owner,fa121_reader_owner,fa121_gateway_owner,fa121_supervisor_owner;

CREATE TABLE lifecycle.state(
    org bigint PRIMARY KEY REFERENCES faceaccess.organization ON DELETE RESTRICT,
    revision bigint NOT NULL CHECK(revision>0),
    phase text NOT NULL CHECK (phase IN ('ACTIVE','DRAINING','SUSPENDED','DELETED')),
    pending uuid, deadline timestamptz, since timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((phase='DRAINING')=(pending IS NOT NULL) AND (pending IS NULL)=(deadline IS NULL))
);
CREATE TABLE lifecycle.approval(
    org bigint REFERENCES lifecycle.state, request uuid, actor uuid NOT NULL, reviewer uuid NOT NULL,
    binding bytea NOT NULL CHECK(octet_length(binding)=32), expires timestamptz NOT NULL,
    target text NOT NULL, PRIMARY KEY(org,request), CHECK(actor<>reviewer)
);
CREATE TABLE lifecycle.admission(
    org bigint REFERENCES lifecycle.state, attempt uuid, revision bigint NOT NULL CHECK(revision>0),
    job bigint, correlation text NOT NULL, incarnation uuid UNIQUE NOT NULL,
    exited boolean NOT NULL DEFAULT false, outcome text CHECK(outcome IN ('ACCEPTED','UNKNOWN','REJECTED','RETRY')),
    PRIMARY KEY(org,attempt), CHECK(job IS NOT NULL OR correlation=attempt::text)
);
CREATE UNIQUE INDEX one_live_sender ON lifecycle.admission(org,job) WHERE NOT exited;
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['state','approval','admission'] LOOP
        EXECUTE format('ALTER TABLE lifecycle.%I ENABLE ROW LEVEL SECURITY',t);
        EXECUTE format('ALTER TABLE lifecycle.%I FORCE ROW LEVEL SECURITY',t);
        EXECUTE format('CREATE POLICY scoped ON lifecycle.%I TO fa121_transition_owner,
            fa121_gateway_owner,fa121_supervisor_owner USING (org=faceaccess.current_tenant_id())',t);
    END LOOP;
END $$;
GRANT SELECT,INSERT,UPDATE ON lifecycle.state TO fa121_transition_owner;
GRANT SELECT,INSERT,UPDATE(target) ON lifecycle.approval TO fa121_transition_owner;
GRANT SELECT(org,exited) ON lifecycle.admission TO fa121_transition_owner;
GRANT SELECT,INSERT,UPDATE(outcome) ON lifecycle.admission TO fa121_gateway_owner;
GRANT SELECT(org,incarnation,exited),UPDATE(exited) ON lifecycle.admission TO fa121_supervisor_owner;
GRANT SELECT ON lifecycle.state TO fa121_reader_owner,fa121_gateway_owner;
-- The pin runs before the domain routine sets tenant context. Only this reader can
-- use the separate scope and it overwrites it from the verified call argument.
CREATE POLICY pin ON lifecycle.state FOR SELECT TO fa121_reader_owner
    USING (org::text=current_setting('lifecycle.pin',true));

CREATE FUNCTION lifecycle.pin(o bigint, expected bigint) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
SET lock_timeout='1s' AS $$
DECLARE n bigint;
BEGIN
    IF o IS NULL OR o<=0 OR current_setting('transaction_isolation')<>'read committed' THEN
        RAISE EXCEPTION 'Invalid lifecycle context' USING ERRCODE='42501';
    END IF;
    PERFORM pg_advisory_xact_lock(o);
    PERFORM set_config('lifecycle.pin',o::text,true);
    SELECT revision INTO n FROM lifecycle.state WHERE org=o AND phase='ACTIVE';
    IF n IS NULL OR (expected IS NOT NULL AND expected<>n) THEN
        RAISE EXCEPTION 'Authority unavailable' USING ERRCODE='42501';
    END IF;
    RETURN n;
END $$;
REVOKE ALL ON FUNCTION lifecycle.pin(bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lifecycle.pin(bigint,bigint) TO fa121_reader,fa121_gateway_owner;
ALTER FUNCTION lifecycle.pin(bigint,bigint) OWNER TO fa121_reader_owner;

-- One transaction per tenant for legacy imports. A missing state cannot issue authority.
CREATE POLICY lifecycle_read ON faceaccess.organization FOR SELECT TO fa121_transition_owner USING(true);
GRANT SELECT(organization_id,is_active,deleted_at),UPDATE(is_active,updated_at,deleted_at)
    ON faceaccess.organization TO fa121_transition_owner;
CREATE POLICY lifecycle_update ON faceaccess.organization FOR UPDATE TO fa121_transition_owner
    USING(deleted_at IS NULL) WITH CHECK(true);
CREATE FUNCTION lifecycle.backfill(o bigint) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on AS $$
DECLARE target text;
BEGIN
    PERFORM pg_advisory_xact_lock(o);
    PERFORM faceaccess.set_tenant_context(o);
    SELECT CASE WHEN deleted_at IS NOT NULL THEN 'DELETED' WHEN is_active THEN 'ACTIVE' ELSE 'SUSPENDED' END
        INTO STRICT target FROM faceaccess.organization WHERE organization_id=o;
    INSERT INTO lifecycle.state(org,revision,phase) VALUES(o,1,target) ON CONFLICT DO NOTHING;
    IF FOUND THEN RETURN true; END IF;
    IF NOT EXISTS(SELECT FROM lifecycle.state WHERE org=o AND phase=target) THEN
        RAISE EXCEPTION 'Conflicting lifecycle state';
    END IF;
    RETURN false;
END $$;
REVOKE ALL ON FUNCTION lifecycle.backfill(bigint) FROM PUBLIC;
ALTER FUNCTION lifecycle.backfill(bigint) OWNER TO fa121_transition_owner;

CREATE FUNCTION lifecycle.initialize() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp SET row_security=on AS $$
BEGIN
    PERFORM lifecycle.backfill(NEW.organization_id);
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION lifecycle.initialize() FROM PUBLIC;
CREATE TRIGGER initialize_revision AFTER INSERT ON faceaccess.organization
    FOR EACH ROW EXECUTE FUNCTION lifecycle.initialize();
ALTER FUNCTION lifecycle.initialize() OWNER TO fa121_transition_owner;

REVOKE CREATE ON SCHEMA lifecycle FROM fa121_reader_owner,fa121_transition_owner,fa121_gateway_owner,fa121_supervisor_owner;
