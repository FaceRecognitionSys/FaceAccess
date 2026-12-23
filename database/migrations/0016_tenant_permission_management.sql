-- Step 50.1. Preserve the existing permission table, tenant boundary and authorization lock.
GRANT USAGE ON SCHEMA faceaccess,faceaccess_api,faceaccess_auth_internal TO faceaccess_permission_admin_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_permission_admin;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess.set_tenant_context(bigint),
    faceaccess_auth_internal.enter_activation(bigint,uuid),faceaccess_auth_internal.valid_activation_audit(text,jsonb),
    faceaccess_auth_internal.entitlement_write_allowed(bigint,bigint,bigint,bigint,text) TO faceaccess_permission_admin_owner;
SET LOCAL ROLE faceaccess_login_session_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.role_admin_live(bigint,bigint,bigint,bigint) TO faceaccess_permission_admin_owner;
SET LOCAL ROLE faceaccess_owner;

GRANT SELECT (organization_id,permission_id,user_id,plan_id,zone_id,start_at,end_at,start_time,end_time,status,granted_by,created_at,updated_at),
    INSERT (organization_id,user_id,plan_id,zone_id,start_at,end_at,start_time,end_time,granted_by,created_at,updated_at),
    UPDATE (start_at,end_at,start_time,end_time,status,updated_at) ON faceaccess.permission TO faceaccess_permission_admin_owner;
CREATE POLICY permission_admin_read ON faceaccess.permission FOR SELECT TO faceaccess_permission_admin_owner USING (true);
CREATE POLICY permission_admin_insert ON faceaccess.permission FOR INSERT TO faceaccess_permission_admin_owner WITH CHECK (status='ACTIVE');
CREATE POLICY permission_admin_update ON faceaccess.permission FOR UPDATE TO faceaccess_permission_admin_owner
    USING (status<>'REVOKED') WITH CHECK (true);

GRANT SELECT (organization_id,is_active,deleted_at) ON faceaccess.organization TO faceaccess_permission_admin_owner;
CREATE POLICY permission_admin_org_read ON faceaccess.organization FOR SELECT TO faceaccess_permission_admin_owner
    USING (is_active AND deleted_at IS NULL);
GRANT SELECT (organization_id,user_id,is_active,deleted_at), UPDATE (user_id) ON faceaccess.app_user TO faceaccess_permission_admin_owner;
GRANT SELECT (organization_id,plan_id,is_active,deleted_at), UPDATE (plan_id) ON faceaccess.access_plan TO faceaccess_permission_admin_owner;
GRANT SELECT (organization_id,location_id,time_zone,is_active), UPDATE (location_id) ON faceaccess.location TO faceaccess_permission_admin_owner;
GRANT SELECT (organization_id,zone_id,location_id,is_active), UPDATE (zone_id) ON faceaccess.zone TO faceaccess_permission_admin_owner;
-- Column UPDATE grants permit row locks. These policies reject dependency writes.
DO $dependencies$
DECLARE relation text;
BEGIN
    FOREACH relation IN ARRAY ARRAY['app_user','access_plan','location','zone'] LOOP
        EXECUTE format('CREATE POLICY permission_admin_dependency_read ON faceaccess.%I FOR SELECT TO faceaccess_permission_admin_owner USING (true)',relation);
        EXECUTE format('CREATE POLICY permission_admin_dependency_lock ON faceaccess.%I FOR UPDATE TO faceaccess_permission_admin_owner USING (true) WITH CHECK (false)',relation);
    END LOOP;
END;
$dependencies$;
GRANT SELECT (organization_id,user_id,plan_id,start_at,end_at,status) ON faceaccess.user_access_plan TO faceaccess_permission_admin_owner;
CREATE POLICY permission_admin_subscription_read ON faceaccess.user_access_plan FOR SELECT TO faceaccess_permission_admin_owner USING (true);

GRANT SELECT (organization_id,access_point_id,zone_id) ON faceaccess.access_point TO faceaccess_permission_admin_owner;
GRANT SELECT (organization_id,access_log_id,access_point_id,user_id) ON faceaccess.access_log TO faceaccess_permission_admin_owner;
CREATE POLICY permission_admin_point_read ON faceaccess.access_point FOR SELECT TO faceaccess_permission_admin_owner USING (true);
CREATE POLICY permission_admin_log_read ON faceaccess.access_log FOR SELECT TO faceaccess_permission_admin_owner USING (true);
GRANT SELECT (organization_id,access_point_id,access_log_id,source,command_type,status,requested_at,acknowledged_at),
    UPDATE (status,completed_at) ON faceaccess.gate_command TO faceaccess_permission_admin_owner;
CREATE POLICY permission_admin_open_read ON faceaccess.gate_command FOR SELECT TO faceaccess_permission_admin_owner
    USING (source='AUTOMATIC' AND command_type='OPEN' AND acknowledged_at IS NULL AND status IN ('PENDING','CANCELLED'));
CREATE POLICY permission_admin_open_cancel ON faceaccess.gate_command FOR UPDATE TO faceaccess_permission_admin_owner
    USING (source='AUTOMATIC' AND command_type='OPEN' AND acknowledged_at IS NULL AND status='PENDING')
    WITH CHECK (source='AUTOMATIC' AND command_type='OPEN' AND acknowledged_at IS NULL AND status='CANCELLED');

CREATE FUNCTION faceaccess_auth_internal.permission_zone_valid(p_zone_name text)
RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT EXISTS (SELECT FROM pg_timezone_names tz WHERE tz.name=p_zone_name
        AND (p_zone_name='UTC' OR p_zone_name ~ '^[A-Za-z]+(/[A-Za-z0-9_+-]+)+$' AND p_zone_name !~ '^(posix|right|SystemV)/'));
$body$;

CREATE FUNCTION faceaccess_auth_internal.permission_period(p_status text,p_start timestamptz,p_end timestamptz,p_at timestamptz)
RETURNS text LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT CASE WHEN p_status<>'ACTIVE' THEN p_status WHEN p_start>p_at THEN 'SCHEDULED'
        WHEN p_end<=p_at THEN 'EXPIRED' ELSE 'CURRENT' END;
$body$;

CREATE FUNCTION faceaccess_auth_internal.permission_schedule_matches(p_at timestamptz,p_zone_name text,p_start time,p_end time)
RETURNS boolean LANGUAGE plpgsql STABLE SET search_path=pg_catalog,pg_temp AS $body$
DECLARE local_time time;
BEGIN
    IF p_at IS NULL OR NOT isfinite(p_at) OR NOT faceaccess_auth_internal.permission_zone_valid(p_zone_name) THEN RETURN false; END IF;
    IF p_start IS NULL AND p_end IS NULL THEN RETURN true; END IF;
    IF p_start IS NULL OR p_end IS NULL OR p_start=p_end OR p_start>=time '24:00' OR p_end>=time '24:00' THEN RETURN false; END IF;
    local_time := timezone(p_zone_name,p_at)::time;
    RETURN CASE WHEN p_start<p_end THEN local_time>=p_start AND local_time<p_end
        ELSE local_time>=p_start OR local_time<p_end END;
END;
$body$;

-- Internal permission component only. The future entry path must check device, point and proof.
CREATE FUNCTION faceaccess_auth_internal.permission_applies(p_org bigint,p_user bigint,p_zone bigint,p_at timestamptz)
RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT (p_org IS NOT NULL AND p_org=faceaccess.current_tenant_id() AND EXISTS (
        SELECT FROM faceaccess.permission p
        JOIN faceaccess.organization o USING (organization_id)
        JOIN faceaccess.zone z USING (organization_id,zone_id)
        JOIN faceaccess.location l USING (organization_id,location_id)
        JOIN faceaccess.app_user u ON u.organization_id=p.organization_id AND u.user_id=p_user
        WHERE p.organization_id=p_org AND p.zone_id=p_zone AND p_at IS NOT NULL AND isfinite(p_at)
            AND o.is_active AND o.deleted_at IS NULL AND z.is_active AND l.is_active AND u.is_active AND u.deleted_at IS NULL
            AND faceaccess_auth_internal.permission_period(p.status,p.start_at,p.end_at,p_at)='CURRENT'
            AND faceaccess_auth_internal.permission_schedule_matches(p_at,l.time_zone,p.start_time,p.end_time)
            AND (p.user_id=p_user OR EXISTS (
                SELECT FROM faceaccess.access_plan plan JOIN faceaccess.user_access_plan term USING (organization_id,plan_id)
                WHERE plan.organization_id=p_org AND plan.plan_id=p.plan_id AND plan.is_active AND plan.deleted_at IS NULL
                    AND term.user_id=p_user AND term.status='ACTIVE' AND term.start_at<=p_at AND (term.end_at IS NULL OR term.end_at>p_at)
            ))
    )) IS TRUE;
$body$;

CREATE FUNCTION faceaccess_auth_internal.permission_admin_rows(p_org bigint,p_at timestamptz)
RETURNS TABLE(id bigint,zone_id bigint,user_id bigint,plan_id bigint,status text,period_state text,payload jsonb)
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT p.permission_id,p.zone_id,p.user_id,p.plan_id,p.status,s.state,
        jsonb_build_object('permission_id',p.permission_id,'zone_id',p.zone_id,'user_id',p.user_id,'plan_id',p.plan_id,
            'start_at',p.start_at,'end_at',p.end_at,'start_time',p.start_time,'end_time',p.end_time,'status',p.status,
            'period_state',s.state,'time_zone',l.time_zone,'granted_by',p.granted_by,'created_at',p.created_at,'updated_at',p.updated_at)
    FROM faceaccess.permission p JOIN faceaccess.zone z USING (organization_id,zone_id)
    JOIN faceaccess.location l USING (organization_id,location_id)
    CROSS JOIN LATERAL (SELECT faceaccess_auth_internal.permission_period(p.status,p.start_at,p.end_at,p_at) AS state) s
    WHERE p.organization_id=p_org;
$body$;

CREATE FUNCTION faceaccess_auth_internal.permission_admin_audit_shape(p_action text,p_outcome text,p_target bigint,p_meta jsonb)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
    IF p_action NOT IN ('admin_permission_create','admin_permission_update','admin_permission_suspend',
        'admin_permission_revoke','admin_permission_read_denied') THEN RETURN false; END IF;
    IF p_outcome='DENIED' THEN RETURN p_target IS NULL AND p_meta='{"reason":"not_authorized"}'::jsonb; END IF;
    IF (p_outcome='SUCCESS' AND p_target>0 AND p_action<>'admin_permission_read_denied'
        AND jsonb_typeof(p_meta->'fields')='array'
        AND jsonb_typeof(p_meta->'zone_id')='number' AND p_meta->>'zone_id' ~ '^[1-9][0-9]{0,18}$'
        AND ((p_meta->'user_id'='null'::jsonb AND jsonb_typeof(p_meta->'plan_id')='number'
            AND p_meta->>'plan_id' ~ '^[1-9][0-9]{0,18}$')
            OR (p_meta->'plan_id'='null'::jsonb AND jsonb_typeof(p_meta->'user_id')='number'
            AND p_meta->>'user_id' ~ '^[1-9][0-9]{0,18}$'))
        AND jsonb_typeof(p_meta->'opens_cancelled')='number' AND p_meta->>'opens_cancelled' ~ '^[0-9]{1,19}$'
        AND p_meta=jsonb_build_object('fields',p_meta->'fields','zone_id',p_meta->'zone_id','user_id',p_meta->'user_id',
            'plan_id',p_meta->'plan_id','previous_status',p_meta->'previous_status','status',p_meta->'status','opens_cancelled',p_meta->'opens_cancelled')
        AND CASE p_action
            WHEN 'admin_permission_create' THEN p_meta->'previous_status'='null'::jsonb AND p_meta->>'status'='ACTIVE'
            WHEN 'admin_permission_update' THEN p_meta->>'previous_status' IN ('ACTIVE','SUSPENDED')
                AND p_meta->'previous_status'=p_meta->'status'
            WHEN 'admin_permission_suspend' THEN p_meta->>'previous_status'='ACTIVE' AND p_meta->>'status'='SUSPENDED'
            ELSE p_meta->>'previous_status' IN ('ACTIVE','SUSPENDED') AND p_meta->>'status'='REVOKED' END
    ) IS NOT TRUE THEN RETURN false; END IF;
    IF p_action IN ('admin_permission_suspend','admin_permission_revoke') THEN RETURN p_meta->'fields'='["status"]'::jsonb; END IF;
    RETURN jsonb_array_length(p_meta->'fields') BETWEEN 1 AND 4 AND NOT EXISTS (
        SELECT FROM jsonb_array_elements(p_meta->'fields') f(value) WHERE jsonb_typeof(value)<>'string'
            OR value#>>'{}' NOT IN ('start_at','end_at','start_time','end_time'));
END;
$body$;
GRANT SELECT (organization_id,action,outcome,request_id),
    INSERT (organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    ON faceaccess.audit_log TO faceaccess_permission_admin_owner;
CREATE POLICY permission_admin_audit_read ON faceaccess.audit_log FOR SELECT TO faceaccess_permission_admin_owner
    USING (starts_with(action,'admin_permission_'));
CREATE POLICY permission_admin_audit_insert ON faceaccess.audit_log FOR INSERT TO faceaccess_permission_admin_owner
    WITH CHECK ((actor_type='USER' AND actor_user_id IS NOT NULL AND ip_address IS NULL AND target_type='permission'
        AND request_id<>'00000000-0000-0000-0000-000000000000'
        AND faceaccess_auth_internal.permission_admin_audit_shape(action,outcome,target_id,metadata)) IS TRUE);
CREATE POLICY permission_admin_audit_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (NOT starts_with(action,'admin_permission_') OR current_user='faceaccess_permission_admin_owner');
CREATE POLICY permission_admin_audit_update_guard ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (NOT starts_with(action,'admin_permission_')) WITH CHECK (NOT starts_with(action,'admin_permission_'));
CREATE POLICY permission_admin_audit_delete_guard ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (NOT starts_with(action,'admin_permission_'));
CREATE UNIQUE INDEX permission_admin_success_request_idx ON faceaccess.audit_log (organization_id,request_id)
    WHERE starts_with(action,'admin_permission_') AND outcome='SUCCESS';

CREATE FUNCTION faceaccess_auth_internal.permission_admin_audit(p_org bigint,p_actor bigint,p_request uuid,p_action text,p_target bigint,p_meta jsonb)
RETURNS void LANGUAGE sql SET search_path=pg_catalog,pg_temp AS $body$
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'USER',p_actor,p_action,'permission',p_target,CASE WHEN p_target IS NULL THEN 'DENIED' ELSE 'SUCCESS' END,
        clock_timestamp(),p_request,coalesce(p_meta,'{"reason":"not_authorized"}'::jsonb));
$body$;

CREATE FUNCTION faceaccess_api.admin_permission_read(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,
    p_id bigint,p_after bigint,p_zone bigint,p_user bigint,p_plan bigint,p_status text,p_state text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE actor record; request uuid := gen_random_uuid(); moment timestamptz; result jsonb;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(p_org,request);
    SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF 'manage_access_permissions'=ANY(actor.capabilities) THEN
        moment := clock_timestamp();
        IF p_id IS NOT NULL THEN
            SELECT r.payload INTO result FROM faceaccess_auth_internal.permission_admin_rows(p_org,moment) r WHERE r.id=p_id;
        ELSIF p_after>=0 AND (p_user IS NULL OR p_plan IS NULL)
            AND (p_status IS NULL OR p_status IN ('ACTIVE','SUSPENDED','REVOKED'))
            AND (p_state IS NULL OR p_state IN ('SCHEDULED','CURRENT','EXPIRED','SUSPENDED','REVOKED')) THEN
            WITH page AS MATERIALIZED (
                SELECT r.id,r.payload FROM faceaccess_auth_internal.permission_admin_rows(p_org,moment) r
                WHERE r.id>p_after AND (p_zone IS NULL OR r.zone_id=p_zone) AND (p_user IS NULL OR r.user_id=p_user)
                    AND (p_plan IS NULL OR r.plan_id=p_plan) AND (p_status IS NULL OR r.status=p_status)
                    AND (p_state IS NULL OR r.period_state=p_state)
                ORDER BY r.id LIMIT 51
            )
            SELECT jsonb_build_object('items',coalesce(jsonb_agg(payload ORDER BY id),'[]'::jsonb),
                'next_after',CASE WHEN (SELECT count(*) FROM page)>50 THEN max(id) END) INTO result
            FROM (SELECT * FROM page ORDER BY id LIMIT 50) visible;
        END IF;
    END IF;
    IF result IS NULL THEN
        PERFORM faceaccess_auth_internal.permission_admin_audit(p_org,p_actor,request,'admin_permission_read_denied',NULL,NULL);
    END IF;
    RETURN result;
END;
$body$;

CREATE FUNCTION faceaccess_api.admin_permission_change(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,p_op text,
    p_request uuid,p_id bigint,p_expected timestamptz,p_zone bigint,p_user bigint,p_plan bigint,
    p_start_at timestamptz,p_end_at timestamptz,p_start_time time,p_end_time time)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE
    actor record; prior record; fields text[]; result jsonb;
    grant_id bigint; zone_key bigint := p_zone; user_key bigint := p_user; plan_key bigint := p_plan; location_key bigint;
    zone_name text; moment timestamptz; opens bigint := 0; new_status text := 'ACTIVE'; old_status text;
BEGIN
    IF p_request IS NULL OR p_request='00000000-0000-0000-0000-000000000000'
        OR (p_op IN ('create','update','suspend','revoke')) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_request);
    SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
    IF NOT FOUND THEN RETURN NULL; END IF;
    <<mutation>> BEGIN
        IF ('manage_access_permissions'=ANY(actor.capabilities) AND clock_timestamp()<actor.verified_at+interval '5 minutes') IS NOT TRUE
            OR EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id=p_org AND a.request_id=p_request
                AND starts_with(a.action,'admin_permission_') AND a.outcome='SUCCESS') THEN EXIT mutation; END IF;
        IF p_op<>'create' THEN
            SELECT zone_id,user_id,plan_id INTO zone_key,user_key,plan_key FROM faceaccess.permission
            WHERE organization_id=p_org AND permission_id=p_id;
            IF NOT FOUND THEN EXIT mutation; END IF;
        END IF;
        IF p_op IN ('create','update') THEN
            IF (user_key IS NULL)=(plan_key IS NULL) OR zone_key IS NULL
                OR p_start_at IS NOT NULL AND (NOT isfinite(p_start_at) OR p_start_at<'0001-01-01 00:00+00'::timestamptz OR p_start_at>='10000-01-01 00:00+00'::timestamptz)
                OR p_end_at IS NOT NULL AND (NOT isfinite(p_end_at) OR p_end_at<'0001-01-01 00:00+00'::timestamptz OR p_end_at>='10000-01-01 00:00+00'::timestamptz)
                OR p_end_at<=p_start_at OR (p_start_time IS NULL)<>(p_end_time IS NULL)
                OR p_start_time=p_end_time OR p_start_time>=time '24:00' OR p_end_time>=time '24:00' THEN EXIT mutation; END IF;
            IF user_key IS NOT NULL THEN
                PERFORM FROM faceaccess.app_user WHERE organization_id=p_org AND user_id=user_key AND is_active AND deleted_at IS NULL FOR SHARE;
            ELSE
                PERFORM FROM faceaccess.access_plan WHERE organization_id=p_org AND plan_id=plan_key AND is_active AND deleted_at IS NULL FOR SHARE;
            END IF;
            IF NOT FOUND THEN EXIT mutation; END IF;
            SELECT location_id INTO location_key FROM faceaccess.zone WHERE organization_id=p_org AND zone_id=zone_key;
            IF NOT FOUND THEN EXIT mutation; END IF;
            SELECT time_zone INTO zone_name FROM faceaccess.location WHERE organization_id=p_org AND location_id=location_key AND is_active FOR SHARE;
            IF NOT FOUND OR NOT faceaccess_auth_internal.permission_zone_valid(zone_name) THEN EXIT mutation; END IF;
            PERFORM FROM faceaccess.zone WHERE organization_id=p_org AND zone_id=zone_key AND location_id=location_key AND is_active FOR SHARE;
            IF NOT FOUND THEN EXIT mutation; END IF;
        END IF;
        IF p_op<>'create' THEN
            SELECT start_at,end_at,start_time,end_time,status,updated_at INTO prior FROM faceaccess.permission
            WHERE organization_id=p_org AND permission_id=p_id AND status<>'REVOKED' FOR UPDATE;
            IF NOT FOUND OR prior.updated_at IS DISTINCT FROM p_expected
                OR p_op='suspend' AND prior.status<>'ACTIVE' THEN EXIT mutation; END IF;
            old_status := prior.status;
        END IF;
        moment := clock_timestamp();
        IF p_op='create' THEN
            INSERT INTO faceaccess.permission(organization_id,zone_id,user_id,plan_id,start_at,end_at,start_time,end_time,granted_by,created_at,updated_at)
            VALUES(p_org,zone_key,user_key,plan_key,p_start_at,p_end_at,p_start_time,p_end_time,p_actor,moment,moment)
            RETURNING permission_id INTO grant_id;
            fields := ARRAY['start_at','end_at','start_time','end_time'];
        ELSE
            IF p_op='update' THEN
                fields := array_remove(ARRAY[CASE WHEN prior.start_at IS DISTINCT FROM p_start_at THEN 'start_at' END,
                    CASE WHEN prior.end_at IS DISTINCT FROM p_end_at THEN 'end_at' END,
                    CASE WHEN prior.start_time IS DISTINCT FROM p_start_time THEN 'start_time' END,
                    CASE WHEN prior.end_time IS DISTINCT FROM p_end_time THEN 'end_time' END],NULL);
                IF cardinality(fields)=0 THEN EXIT mutation; END IF;
                new_status := old_status;
                UPDATE faceaccess.permission SET start_at=p_start_at,end_at=p_end_at,start_time=p_start_time,end_time=p_end_time,
                    updated_at=greatest(moment,prior.updated_at+interval '1 microsecond')
                WHERE organization_id=p_org AND permission_id=p_id;
            ELSE
                fields := ARRAY['status'];
                new_status := CASE WHEN p_op='suspend' THEN 'SUSPENDED' ELSE 'REVOKED' END;
                UPDATE faceaccess.permission SET status=new_status,updated_at=greatest(moment,prior.updated_at+interval '1 microsecond')
                WHERE organization_id=p_org AND permission_id=p_id;
            END IF;
            IF NOT FOUND THEN RAISE EXCEPTION 'Permission mutation did not complete'; END IF;
            grant_id := p_id;
        END IF;
        IF old_status='ACTIVE' THEN
            UPDATE faceaccess.gate_command g SET status='CANCELLED',completed_at=greatest(moment,g.requested_at)
            FROM faceaccess.access_point a JOIN faceaccess.access_log log USING (organization_id,access_point_id)
            WHERE g.organization_id=p_org AND a.organization_id=p_org AND a.zone_id=zone_key
                AND g.access_point_id=a.access_point_id AND g.access_log_id=log.access_log_id
                AND g.source='AUTOMATIC' AND g.command_type='OPEN' AND g.acknowledged_at IS NULL AND g.status='PENDING'
                AND (log.user_id=user_key OR EXISTS (
                    SELECT FROM faceaccess.user_access_plan term WHERE term.organization_id=p_org AND term.plan_id=plan_key
                        AND term.user_id=log.user_id AND term.start_at<=g.requested_at
                        AND (term.end_at IS NULL OR term.end_at>g.requested_at)
                ));
            GET DIAGNOSTICS opens=ROW_COUNT;
        END IF;
        IF NOT faceaccess_auth_internal.entitlement_write_allowed(p_org,p_sid,p_actor,p_exp,'manage_access_permissions') THEN
            RAISE EXCEPTION 'Permission authorization expired';
        END IF;
        SELECT r.payload INTO result FROM faceaccess_auth_internal.permission_admin_rows(p_org,clock_timestamp()) r WHERE r.id=grant_id;
        IF result IS NULL THEN RAISE EXCEPTION 'Permission mutation did not complete'; END IF;
    END mutation;
    PERFORM faceaccess_auth_internal.permission_admin_audit(p_org,p_actor,p_request,'admin_permission_'||p_op,
        CASE WHEN result IS NOT NULL THEN grant_id END,
        CASE WHEN result IS NOT NULL THEN jsonb_build_object('fields',fields,'zone_id',zone_key,'user_id',user_key,'plan_id',plan_key,
            'previous_status',old_status,'status',new_status,'opens_cancelled',opens) END);
    RETURN result;
END;
$body$;

DO $grants$
DECLARE signature regprocedure;
BEGIN
    FOREACH signature IN ARRAY ARRAY[
        'faceaccess_auth_internal.permission_zone_valid(text)'::regprocedure,
        'faceaccess_auth_internal.permission_period(text,timestamptz,timestamptz,timestamptz)'::regprocedure,
        'faceaccess_auth_internal.permission_schedule_matches(timestamptz,text,time,time)'::regprocedure,
        'faceaccess_auth_internal.permission_applies(bigint,bigint,bigint,timestamptz)'::regprocedure,
        'faceaccess_auth_internal.permission_admin_rows(bigint,timestamptz)'::regprocedure,
        'faceaccess_auth_internal.permission_admin_audit_shape(text,text,bigint,jsonb)'::regprocedure,
        'faceaccess_auth_internal.permission_admin_audit(bigint,bigint,uuid,text,bigint,jsonb)'::regprocedure
    ] LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',signature);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO faceaccess_permission_admin_owner',signature);
    END LOOP;
    GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_permission_admin_owner;
    FOREACH signature IN ARRAY ARRAY[
        'faceaccess_api.admin_permission_read(bigint,bigint,bigint,bigint,bigint,bigint,bigint,bigint,bigint,text,text)'::regprocedure,
        'faceaccess_api.admin_permission_change(bigint,bigint,bigint,bigint,text,uuid,bigint,timestamptz,bigint,bigint,bigint,timestamptz,timestamptz,time,time)'::regprocedure
    ] LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',signature);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO faceaccess_permission_admin',signature);
        EXECUTE format('ALTER FUNCTION %s OWNER TO faceaccess_permission_admin_owner',signature);
    END LOOP;
    REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_permission_admin_owner;
END;
$grants$;
