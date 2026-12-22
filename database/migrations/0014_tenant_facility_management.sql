-- Step 48.1. The existing restrictive tenant policies apply to every grant below.
GRANT USAGE ON SCHEMA faceaccess,faceaccess_api,faceaccess_auth_internal TO faceaccess_facility_admin_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_facility_admin;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess.set_tenant_context(bigint),
    faceaccess_auth_internal.enter_activation(bigint,uuid),faceaccess_auth_internal.valid_activation_audit(text,jsonb)
    TO faceaccess_facility_admin_owner;
SET LOCAL ROLE faceaccess_login_session_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.role_admin_live(bigint,bigint,bigint,bigint) TO faceaccess_facility_admin_owner;
SET LOCAL ROLE faceaccess_owner;

GRANT SELECT (organization_id,is_active,deleted_at) ON faceaccess.organization TO faceaccess_facility_admin_owner;
CREATE POLICY facility_org_read ON faceaccess.organization FOR SELECT TO faceaccess_facility_admin_owner
    USING (is_active AND deleted_at IS NULL);
GRANT SELECT (organization_id,location_id,name,address,time_zone,is_active,updated_at),
    INSERT (organization_id,name,address,time_zone,updated_at), UPDATE (name,address,time_zone,is_active,updated_at)
    ON faceaccess.location TO faceaccess_facility_admin_owner;
GRANT SELECT (organization_id,zone_id,location_id,name,description,is_active,updated_at),
    INSERT (organization_id,location_id,name,description,updated_at), UPDATE (name,description,is_active,updated_at)
    ON faceaccess.zone TO faceaccess_facility_admin_owner;
GRANT SELECT (organization_id,access_point_id,zone_id,name,type,status,is_active,updated_at),
    INSERT (organization_id,zone_id,name,type,updated_at), UPDATE (name,is_active,updated_at)
    ON faceaccess.access_point TO faceaccess_facility_admin_owner;

-- Only active rows may be changed. Effective activity additionally depends on ancestors.
DO $policies$
DECLARE relation text;
BEGIN
    FOREACH relation IN ARRAY ARRAY['location','zone','access_point'] LOOP
        EXECUTE format('CREATE POLICY facility_read ON faceaccess.%I FOR SELECT TO faceaccess_facility_admin_owner USING (true)',relation);
        EXECUTE format('CREATE POLICY facility_insert ON faceaccess.%I FOR INSERT TO faceaccess_facility_admin_owner WITH CHECK (is_active)',relation);
        EXECUTE format('CREATE POLICY facility_update ON faceaccess.%I FOR UPDATE TO faceaccess_facility_admin_owner USING (is_active) WITH CHECK (true)',relation);
    END LOOP;
END;
$policies$;

GRANT SELECT (organization_id,zone_id,status,end_at,start_time) ON faceaccess.permission TO faceaccess_facility_admin_owner;
CREATE POLICY facility_schedule_read ON faceaccess.permission FOR SELECT TO faceaccess_facility_admin_owner
    USING (status<>'REVOKED' AND start_time IS NOT NULL);
GRANT SELECT (organization_id,access_point_id,command_type,status,requested_at,acknowledged_at),
    UPDATE (status,completed_at) ON faceaccess.gate_command TO faceaccess_facility_admin_owner;
CREATE POLICY facility_pending_open_read ON faceaccess.gate_command FOR SELECT TO faceaccess_facility_admin_owner
    USING (command_type='OPEN');
CREATE POLICY facility_pending_open_cancel ON faceaccess.gate_command FOR UPDATE TO faceaccess_facility_admin_owner
    USING (command_type='OPEN' AND status='PENDING' AND acknowledged_at IS NULL)
    WITH CHECK (command_type='OPEN' AND status='CANCELLED' AND acknowledged_at IS NULL);

CREATE FUNCTION faceaccess_auth_internal.facility_audit_shape(p_action text,p_kind text,p_outcome text,p_target bigint,p_meta jsonb)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
    IF p_kind NOT IN ('location','zone','access_point') OR p_action NOT IN
        ('admin_facility_create','admin_facility_update','admin_facility_deactivate','admin_facility_read_denied') THEN RETURN false; END IF;
    IF p_outcome='DENIED' THEN
        RETURN p_target IS NULL AND p_meta='{"reason":"not_authorized"}'::jsonb;
    END IF;
    IF (p_outcome='SUCCESS' AND p_target>0 AND p_action<>'admin_facility_read_denied'
        AND jsonb_typeof(p_meta->'fields')='array'
        AND jsonb_typeof(p_meta->'opens_cancelled')='number' AND p_meta->>'opens_cancelled' ~ '^[0-9]{1,19}$'
        AND p_meta=jsonb_build_object('fields',p_meta->'fields','previous_active',p_meta->'previous_active',
            'active',p_meta->'active','opens_cancelled',p_meta->'opens_cancelled')
        AND p_meta->'previous_active'=CASE WHEN p_action='admin_facility_create' THEN 'null'::jsonb ELSE 'true'::jsonb END
        AND p_meta->'active'=to_jsonb(p_action<>'admin_facility_deactivate')) IS NOT TRUE THEN RETURN false; END IF;
    RETURN jsonb_array_length(p_meta->'fields') BETWEEN 1 AND 3 AND NOT EXISTS (
        SELECT FROM jsonb_array_elements(p_meta->'fields') AS field(value) WHERE jsonb_typeof(value)<>'string'
        OR CASE WHEN p_action='admin_facility_deactivate' THEN value<>'"is_active"'::jsonb
            WHEN p_action='admin_facility_update' THEN value#>>'{}' NOT IN ('name','address','time_zone','description')
            WHEN p_kind='location' THEN value#>>'{}' NOT IN ('name','address','time_zone')
            WHEN p_kind='zone' THEN value#>>'{}' NOT IN ('name','description','location_id')
            ELSE value#>>'{}' NOT IN ('name','type','zone_id') END);
END;
$body$;
GRANT SELECT (organization_id,action,outcome,request_id),
    INSERT (organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    ON faceaccess.audit_log TO faceaccess_facility_admin_owner;
CREATE POLICY facility_audit_read ON faceaccess.audit_log FOR SELECT TO faceaccess_facility_admin_owner
    USING (starts_with(action,'admin_facility_'));
CREATE POLICY facility_audit_insert ON faceaccess.audit_log FOR INSERT TO faceaccess_facility_admin_owner
    WITH CHECK ((actor_type='USER' AND actor_user_id IS NOT NULL AND ip_address IS NULL
        AND request_id<>'00000000-0000-0000-0000-000000000000'
        AND faceaccess_auth_internal.facility_audit_shape(action,target_type,outcome,target_id,metadata)) IS TRUE);
CREATE POLICY facility_audit_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (NOT starts_with(action,'admin_facility_') OR current_user='faceaccess_facility_admin_owner');
CREATE POLICY facility_audit_update_guard ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (NOT starts_with(action,'admin_facility_')) WITH CHECK (NOT starts_with(action,'admin_facility_'));
CREATE POLICY facility_audit_delete_guard ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (NOT starts_with(action,'admin_facility_'));
CREATE UNIQUE INDEX facility_success_request_idx ON faceaccess.audit_log (organization_id,request_id)
    WHERE starts_with(action,'admin_facility_') AND outcome='SUCCESS';

CREATE FUNCTION faceaccess_auth_internal.facility_audit(p_org bigint,p_actor bigint,p_request uuid,p_kind text,
    p_action text,p_target bigint,p_meta jsonb)
RETURNS void LANGUAGE sql SET search_path=pg_catalog,pg_temp AS $body$
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'USER',p_actor,p_action,p_kind,p_target,CASE WHEN p_target IS NULL THEN 'DENIED' ELSE 'SUCCESS' END,
        clock_timestamp(),p_request,coalesce(p_meta,'{"reason":"not_authorized"}'::jsonb));
$body$;

-- The same explicit projection drives reads, parent checks and post-mutation responses.
CREATE FUNCTION faceaccess_auth_internal.facility_rows(p_org bigint,p_kind text)
RETURNS TABLE(id bigint,parent_id bigint,location_id bigint,zone_id bigint,name text,is_active boolean,
    effective_active boolean,updated_at timestamptz,payload jsonb)
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT l.location_id,NULL::bigint,l.location_id,NULL::bigint,l.name,l.is_active,l.is_active,l.updated_at,
        jsonb_build_object('location_id',l.location_id,'name',l.name,'address',l.address,'time_zone',l.time_zone,
            'is_active',l.is_active,'effective_active',l.is_active,'updated_at',l.updated_at)
    FROM faceaccess.location l JOIN faceaccess.organization o USING (organization_id)
    WHERE p_kind='location' AND l.organization_id=p_org AND o.is_active AND o.deleted_at IS NULL
    UNION ALL
    SELECT z.zone_id,l.location_id,l.location_id,z.zone_id,z.name,z.is_active,z.is_active AND l.is_active,z.updated_at,
        jsonb_build_object('zone_id',z.zone_id,'location_id',l.location_id,'name',z.name,'description',z.description,
            'is_active',z.is_active,'effective_active',z.is_active AND l.is_active,'updated_at',z.updated_at)
    FROM faceaccess.zone z JOIN faceaccess.location l USING (organization_id,location_id)
    JOIN faceaccess.organization o USING (organization_id)
    WHERE p_kind='zone' AND z.organization_id=p_org AND o.is_active AND o.deleted_at IS NULL
    UNION ALL
    SELECT a.access_point_id,z.zone_id,l.location_id,z.zone_id,a.name,a.is_active,
        a.is_active AND z.is_active AND l.is_active,a.updated_at,
        jsonb_build_object('access_point_id',a.access_point_id,'zone_id',z.zone_id,'name',a.name,'type',a.type,'status',a.status,
            'is_active',a.is_active,'effective_active',a.is_active AND z.is_active AND l.is_active,'updated_at',a.updated_at)
    FROM faceaccess.access_point a JOIN faceaccess.zone z USING (organization_id,zone_id)
    JOIN faceaccess.location l USING (organization_id,location_id) JOIN faceaccess.organization o USING (organization_id)
    WHERE p_kind='access_point' AND a.organization_id=p_org AND o.is_active AND o.deleted_at IS NULL;
$body$;

CREATE FUNCTION faceaccess_api.admin_facility_read(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,
    p_kind text,p_id bigint,p_after bigint,p_prefix text,p_effective boolean,p_parent bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET lock_timeout='5s' AS $body$
DECLARE actor record; request uuid := gen_random_uuid(); result jsonb;
BEGIN
    IF (p_kind IN ('location','zone','access_point')) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,request);
    SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF 'manage_locations'=ANY(actor.capabilities) THEN
        IF p_id IS NOT NULL THEN
            SELECT r.payload INTO result FROM faceaccess_auth_internal.facility_rows(p_org,p_kind) r WHERE r.id=p_id;
        ELSIF p_after>=0 AND (p_parent IS NULL OR p_kind<>'location' AND p_parent>0)
            AND (p_prefix IS NULL OR length(p_prefix) BETWEEN 1 AND 100 AND p_prefix !~ '[[:cntrl:]]' AND p_prefix ~ '[^[:space:]]') THEN
            IF p_parent IS NULL OR EXISTS (SELECT FROM faceaccess_auth_internal.facility_rows(p_org,
                CASE p_kind WHEN 'zone' THEN 'location' ELSE 'zone' END) parent WHERE parent.id=p_parent) THEN
                WITH page AS MATERIALIZED (
                    SELECT r.id,r.payload FROM faceaccess_auth_internal.facility_rows(p_org,p_kind) r
                    WHERE r.id>p_after AND (p_parent IS NULL OR r.parent_id=p_parent)
                        AND (p_effective IS NULL OR r.effective_active=p_effective)
                        AND (p_prefix IS NULL OR starts_with(lower(r.name),lower(btrim(p_prefix))))
                    ORDER BY r.id LIMIT 51
                )
                SELECT jsonb_build_object('items',coalesce(jsonb_agg(payload ORDER BY id),'[]'::jsonb),
                    'next_after',CASE WHEN (SELECT count(*) FROM page)>50 THEN max(id) END) INTO result
                FROM (SELECT * FROM page ORDER BY id LIMIT 50) visible;
            END IF;
        END IF;
    END IF;
    IF result IS NULL THEN
        PERFORM faceaccess_auth_internal.facility_audit(p_org,p_actor,request,p_kind,'admin_facility_read_denied',NULL,NULL);
    END IF;
    RETURN result;
END;
$body$;

CREATE FUNCTION faceaccess_api.admin_facility_change(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,
    p_kind text,p_op text,p_request uuid,p_id bigint,p_expected timestamptz,p_parent bigint,
    p_name text,p_detail text,p_time_zone text,p_type text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET lock_timeout='5s' AS $body$
DECLARE
    actor record; target record; hierarchy record; fields text[]; result jsonb;
    location_key bigint; zone_key bigint; target_id bigint; opens bigint := 0;
    moment timestamptz; revised timestamptz; zone_changed boolean := false;
    action_name text := 'admin_facility_'||p_op;
    new_name text := btrim(p_name); new_detail text := btrim(p_detail);
BEGIN
    IF p_request IS NULL OR p_request='00000000-0000-0000-0000-000000000000'
        OR (p_kind IN ('location','zone','access_point') AND p_op IN ('create','update','deactivate')) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_request);
    SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
    IF NOT FOUND THEN RETURN NULL; END IF;
    <<mutation>> BEGIN
        IF ('manage_locations'=ANY(actor.capabilities) AND clock_timestamp()<actor.verified_at+interval '5 minutes') IS NOT TRUE
            OR EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id=p_org AND a.request_id=p_request
                AND starts_with(a.action,'admin_facility_') AND a.outcome='SUCCESS') THEN EXIT mutation; END IF;
        IF p_op<>'deactivate' AND ((length(new_name) BETWEEN 1 AND 100 AND new_name !~ '[[:cntrl:]]'
            AND new_name ~ '[^[:space:]]') IS NOT TRUE
            OR p_detail IS NOT NULL AND (length(new_detail)>255 OR p_detail ~ '[[:cntrl:]]')
            OR p_kind='location' AND (new_detail ~ '[^[:space:]]' AND length(p_time_zone)<=100
                AND (p_time_zone='UTC' OR p_time_zone ~ '^[A-Za-z]+(/[A-Za-z0-9_+-]+)+$'
                    AND p_time_zone !~ '^(posix|right|SystemV)/')
                AND EXISTS (SELECT FROM pg_timezone_names tz WHERE tz.name=p_time_zone)) IS NOT TRUE)
        THEN EXIT mutation; END IF;

        IF p_op='create' THEN
            IF p_kind<>'location' THEN
                SELECT * INTO hierarchy FROM faceaccess_auth_internal.facility_rows(p_org,
                    CASE p_kind WHEN 'zone' THEN 'location' ELSE 'zone' END) r WHERE r.id=p_parent AND r.effective_active;
                IF NOT FOUND THEN EXIT mutation; END IF;
                location_key := hierarchy.location_id;
                zone_key := hierarchy.zone_id;
            END IF;
        ELSE
            SELECT * INTO target FROM faceaccess_auth_internal.facility_rows(p_org,p_kind) r WHERE r.id=p_id;
            IF NOT FOUND OR p_expected IS NULL OR target.updated_at IS DISTINCT FROM p_expected OR NOT target.is_active
                OR p_op='update' AND NOT target.effective_active THEN EXIT mutation; END IF;
            location_key := target.location_id;
            zone_key := target.zone_id;
        END IF;
        -- All feature writers share the tenant lock and acquire hierarchy row locks in this order.
        IF location_key IS NOT NULL THEN
            PERFORM FROM faceaccess.location WHERE organization_id=p_org AND location_id=location_key AND is_active FOR UPDATE;
            IF NOT FOUND AND (p_op<>'deactivate' OR p_kind='location') THEN EXIT mutation; END IF;
        END IF;
        IF zone_key IS NOT NULL THEN
            PERFORM FROM faceaccess.zone WHERE organization_id=p_org AND zone_id=zone_key AND is_active FOR UPDATE;
            IF NOT FOUND AND (p_op<>'deactivate' OR p_kind='zone') THEN EXIT mutation; END IF;
        END IF;
        IF p_kind='access_point' AND p_op<>'create' THEN
            PERFORM FROM faceaccess.access_point WHERE organization_id=p_org AND access_point_id=p_id AND is_active FOR UPDATE;
            IF NOT FOUND THEN EXIT mutation; END IF;
        END IF;
        moment := clock_timestamp();
        IF p_op='create' THEN
            IF p_kind='location' THEN
                INSERT INTO faceaccess.location(organization_id,name,address,time_zone,updated_at)
                VALUES(p_org,new_name,new_detail,p_time_zone,moment) ON CONFLICT (organization_id,name) DO NOTHING RETURNING location_id INTO target_id;
                fields := ARRAY['name','address','time_zone'];
            ELSIF p_kind='zone' THEN
                INSERT INTO faceaccess.zone(organization_id,location_id,name,description,updated_at)
                VALUES(p_org,location_key,new_name,new_detail,moment) ON CONFLICT (organization_id,location_id,name) DO NOTHING RETURNING zone_id INTO target_id;
                fields := ARRAY['location_id','name','description'];
            ELSE
                IF (p_type IN ('DOOR','GATE','TURNSTILE')) IS NOT TRUE THEN EXIT mutation; END IF;
                INSERT INTO faceaccess.access_point(organization_id,zone_id,name,type,updated_at)
                VALUES(p_org,zone_key,new_name,p_type,moment) ON CONFLICT (organization_id,zone_id,name) DO NOTHING RETURNING access_point_id INTO target_id;
                fields := ARRAY['zone_id','name','type'];
            END IF;
            IF target_id IS NULL THEN EXIT mutation; END IF;
        ELSE
            SELECT * INTO target FROM faceaccess_auth_internal.facility_rows(p_org,p_kind) r WHERE r.id=p_id;
            IF NOT FOUND OR target.updated_at IS DISTINCT FROM p_expected OR NOT target.is_active
                OR p_op='update' AND NOT target.effective_active THEN EXIT mutation; END IF;
            revised := greatest(moment,target.updated_at+interval '1 microsecond');
            IF p_op='deactivate' THEN
                fields := ARRAY['is_active'];
            ELSE
                zone_changed := p_kind='location' AND target.payload->>'time_zone' IS DISTINCT FROM p_time_zone;
                IF zone_changed AND EXISTS (
                    SELECT FROM faceaccess.permission p JOIN faceaccess.zone z USING (organization_id,zone_id)
                    WHERE p.organization_id=p_org AND z.location_id=location_key AND p.status<>'REVOKED'
                        AND p.start_time IS NOT NULL AND (p.end_at IS NULL OR p.end_at>moment)
                ) THEN EXIT mutation; END IF;
                fields := array_remove(ARRAY[
                    CASE WHEN target.name IS DISTINCT FROM new_name THEN 'name' END,
                    CASE WHEN p_kind='location' AND target.payload->>'address' IS DISTINCT FROM new_detail THEN 'address'
                         WHEN p_kind='zone' AND target.payload->>'description' IS DISTINCT FROM new_detail THEN 'description' END,
                    CASE WHEN zone_changed THEN 'time_zone' END],NULL);
                IF cardinality(fields)=0 THEN EXIT mutation; END IF;
            END IF;
            BEGIN
                IF p_kind='location' THEN
                    UPDATE faceaccess.location SET name=CASE WHEN p_op='update' THEN new_name ELSE name END,
                        address=CASE WHEN p_op='update' THEN new_detail ELSE address END,
                        time_zone=CASE WHEN p_op='update' THEN p_time_zone ELSE time_zone END,
                        is_active=(p_op='update'),updated_at=revised WHERE organization_id=p_org AND location_id=p_id;
                ELSIF p_kind='zone' THEN
                    UPDATE faceaccess.zone SET name=CASE WHEN p_op='update' THEN new_name ELSE name END,
                        description=CASE WHEN p_op='update' THEN new_detail ELSE description END,
                        is_active=(p_op='update'),updated_at=revised WHERE organization_id=p_org AND zone_id=p_id;
                ELSE
                    UPDATE faceaccess.access_point SET name=CASE WHEN p_op='update' THEN new_name ELSE name END,
                        is_active=(p_op='update'),updated_at=revised
                    WHERE organization_id=p_org AND access_point_id=p_id;
                END IF;
                IF NOT FOUND THEN RAISE EXCEPTION 'Facility update failed'; END IF;
            EXCEPTION WHEN unique_violation THEN
                EXIT mutation;
            END;
            target_id := p_id;
        END IF;
        IF p_op='deactivate' OR zone_changed THEN
            -- The central OPEN queue authorizes entry. Local emergency egress is independent.
            UPDATE faceaccess.gate_command g SET status='CANCELLED',completed_at=greatest(moment,g.requested_at)
            FROM faceaccess.access_point a JOIN faceaccess.zone z USING (organization_id,zone_id)
            WHERE g.organization_id=p_org AND a.organization_id=p_org AND g.access_point_id=a.access_point_id
                AND g.status='PENDING' AND g.command_type='OPEN' AND g.acknowledged_at IS NULL
                AND CASE p_kind WHEN 'location' THEN z.location_id=target_id
                    WHEN 'zone' THEN z.zone_id=target_id ELSE a.access_point_id=target_id END;
            GET DIAGNOSTICS opens=ROW_COUNT;
        END IF;
        SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
        IF NOT FOUND OR ('manage_locations'=ANY(actor.capabilities)
            AND clock_timestamp()<actor.verified_at+interval '5 minutes') IS NOT TRUE THEN RAISE EXCEPTION 'Facility authorization expired'; END IF;
        SELECT r.payload INTO result FROM faceaccess_auth_internal.facility_rows(p_org,p_kind) r WHERE r.id=target_id;
        IF result IS NULL THEN RAISE EXCEPTION 'Facility mutation did not complete'; END IF;
    END mutation;
    PERFORM faceaccess_auth_internal.facility_audit(p_org,p_actor,p_request,p_kind,action_name,
        CASE WHEN result IS NOT NULL THEN target_id END,
        CASE WHEN result IS NOT NULL THEN jsonb_build_object('fields',fields,
            'previous_active',CASE WHEN p_op<>'create' THEN true END,'active',p_op<>'deactivate','opens_cancelled',opens) END);
    RETURN result;
END;
$body$;

REVOKE ALL ON FUNCTION faceaccess_auth_internal.facility_audit_shape(text,text,text,bigint,jsonb),
    faceaccess_auth_internal.facility_audit(bigint,bigint,uuid,text,text,bigint,jsonb),
    faceaccess_auth_internal.facility_rows(bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.facility_audit_shape(text,text,text,bigint,jsonb),
    faceaccess_auth_internal.facility_audit(bigint,bigint,uuid,text,text,bigint,jsonb),
    faceaccess_auth_internal.facility_rows(bigint,text) TO faceaccess_facility_admin_owner;
REVOKE ALL ON FUNCTION faceaccess_api.admin_facility_read(bigint,bigint,bigint,bigint,text,bigint,bigint,text,boolean,bigint),
    faceaccess_api.admin_facility_change(bigint,bigint,bigint,bigint,text,text,uuid,bigint,timestamptz,bigint,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.admin_facility_read(bigint,bigint,bigint,bigint,text,bigint,bigint,text,boolean,bigint),
    faceaccess_api.admin_facility_change(bigint,bigint,bigint,bigint,text,text,uuid,bigint,timestamptz,bigint,text,text,text,text)
    TO faceaccess_facility_admin;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_facility_admin_owner;
ALTER FUNCTION faceaccess_api.admin_facility_read(bigint,bigint,bigint,bigint,text,bigint,bigint,text,boolean,bigint)
    OWNER TO faceaccess_facility_admin_owner;
ALTER FUNCTION faceaccess_api.admin_facility_change(bigint,bigint,bigint,bigint,text,text,uuid,bigint,timestamptz,bigint,text,text,text,text)
    OWNER TO faceaccess_facility_admin_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_facility_admin_owner;
