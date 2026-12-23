-- Step 49.1. Reuse tenant boundaries and the existing non-revoked exclusion constraint.
GRANT USAGE ON SCHEMA faceaccess,faceaccess_api,faceaccess_auth_internal TO faceaccess_subscription_admin_owner;
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_subscription_admin;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess.set_tenant_context(bigint),
    faceaccess_auth_internal.enter_activation(bigint,uuid),faceaccess_auth_internal.valid_activation_audit(text,jsonb)
    TO faceaccess_subscription_admin_owner;
SET LOCAL ROLE faceaccess_login_session_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.role_admin_live(bigint,bigint,bigint,bigint) TO faceaccess_subscription_admin_owner;
SET LOCAL ROLE faceaccess_owner;

GRANT SELECT (organization_id,plan_id,name,description,duration_days,price,currency_code,is_active,updated_at,deleted_at),
    INSERT (organization_id,name,description,duration_days,price,currency_code,updated_at),
    UPDATE (name,description,duration_days,price,currency_code,is_active,updated_at,deleted_at)
    ON faceaccess.access_plan TO faceaccess_subscription_admin_owner;
CREATE POLICY subscription_plan_read ON faceaccess.access_plan FOR SELECT TO faceaccess_subscription_admin_owner USING (true);
CREATE POLICY subscription_plan_insert ON faceaccess.access_plan FOR INSERT TO faceaccess_subscription_admin_owner
    WITH CHECK (is_active AND deleted_at IS NULL);
CREATE POLICY subscription_plan_update ON faceaccess.access_plan FOR UPDATE TO faceaccess_subscription_admin_owner
    USING (is_active AND deleted_at IS NULL) WITH CHECK (is_active=(deleted_at IS NULL));

GRANT SELECT (organization_id,user_access_plan_id,user_id,plan_id,start_at,end_at,status,assigned_by,assigned_at,updated_at),
    INSERT (organization_id,user_id,plan_id,start_at,end_at,assigned_by,assigned_at,updated_at),
    UPDATE (end_at,status,updated_at) ON faceaccess.user_access_plan TO faceaccess_subscription_admin_owner;
CREATE POLICY subscription_term_read ON faceaccess.user_access_plan FOR SELECT TO faceaccess_subscription_admin_owner USING (true);
CREATE POLICY subscription_term_insert ON faceaccess.user_access_plan FOR INSERT TO faceaccess_subscription_admin_owner
    WITH CHECK (status='ACTIVE');
CREATE POLICY subscription_term_update ON faceaccess.user_access_plan FOR UPDATE TO faceaccess_subscription_admin_owner
    USING (status<>'REVOKED') WITH CHECK (true);

-- PostgreSQL requires a column UPDATE grant for row locks. The policy rejects user writes.
GRANT SELECT (organization_id,user_id,is_active,deleted_at), UPDATE (user_id)
    ON faceaccess.app_user TO faceaccess_subscription_admin_owner;
CREATE POLICY subscription_subject_read ON faceaccess.app_user FOR SELECT TO faceaccess_subscription_admin_owner
    USING (is_active AND deleted_at IS NULL);
CREATE POLICY subscription_subject_lock ON faceaccess.app_user FOR UPDATE TO faceaccess_subscription_admin_owner
    USING (is_active AND deleted_at IS NULL) WITH CHECK (false);

CREATE FUNCTION faceaccess_auth_internal.entitlement_audit_shape(p_action text,p_kind text,p_outcome text,p_target bigint,p_meta jsonb)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $body$
BEGIN
    IF ((p_kind='access_plan' AND p_action IN ('admin_entitlement_plan_create','admin_entitlement_plan_update',
            'admin_entitlement_plan_retire','admin_entitlement_plan_read'))
        OR (p_kind='user_access_plan' AND p_action IN ('admin_entitlement_term_create','admin_entitlement_term_renew',
            'admin_entitlement_term_suspend','admin_entitlement_term_revoke','admin_entitlement_term_read'))) IS NOT TRUE THEN
        RETURN false;
    END IF;
    IF p_outcome='DENIED' THEN RETURN p_target IS NULL AND p_meta='{"reason":"not_authorized"}'::jsonb; END IF;
    IF (p_outcome='SUCCESS' AND p_target>0 AND right(p_action,5)<>'_read') IS NOT TRUE THEN RETURN false; END IF;
    IF p_kind='access_plan' THEN
        IF (jsonb_typeof(p_meta->'fields')='array' AND p_meta->'active'=to_jsonb(p_action<>'admin_entitlement_plan_retire')
            AND p_meta=jsonb_build_object('active',p_meta->'active','fields',p_meta->'fields')) IS NOT TRUE THEN RETURN false; END IF;
        IF p_action='admin_entitlement_plan_retire' THEN RETURN p_meta->'fields'='["is_active","retired_at"]'::jsonb; END IF;
        RETURN jsonb_array_length(p_meta->'fields') BETWEEN 1 AND 5 AND NOT EXISTS (
            SELECT FROM jsonb_array_elements(p_meta->'fields') AS field(value)
            WHERE jsonb_typeof(value)<>'string' OR value#>>'{}' NOT IN ('name','description','duration_days','price','currency_code'));
    END IF;
    RETURN (p_meta=jsonb_build_object('status',p_meta->'status','previous_status',p_meta->'previous_status',
            'predecessor_id',p_meta->'predecessor_id','closed_open_term',p_meta->'closed_open_term')
        AND p_meta->'status'=to_jsonb(CASE p_action WHEN 'admin_entitlement_term_suspend' THEN 'SUSPENDED'
            WHEN 'admin_entitlement_term_revoke' THEN 'REVOKED' ELSE 'ACTIVE' END)
        AND CASE p_action WHEN 'admin_entitlement_term_create' THEN p_meta->'previous_status'='null'::jsonb
            WHEN 'admin_entitlement_term_revoke' THEN p_meta->>'previous_status' IN ('ACTIVE','SUSPENDED')
            ELSE p_meta->'previous_status'='"ACTIVE"'::jsonb END
        AND CASE WHEN p_action='admin_entitlement_term_renew'
            THEN jsonb_typeof(p_meta->'predecessor_id')='number' AND p_meta->>'predecessor_id' ~ '^[1-9][0-9]{0,18}$'
                AND jsonb_typeof(p_meta->'closed_open_term')='boolean'
            ELSE p_meta->'predecessor_id'='null'::jsonb AND p_meta->'closed_open_term'='false'::jsonb END) IS TRUE;
END;
$body$;
GRANT SELECT (organization_id,action,outcome,request_id),
    INSERT (organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    ON faceaccess.audit_log TO faceaccess_subscription_admin_owner;
CREATE POLICY entitlement_audit_read ON faceaccess.audit_log FOR SELECT TO faceaccess_subscription_admin_owner
    USING (starts_with(action,'admin_entitlement_'));
CREATE POLICY entitlement_audit_insert ON faceaccess.audit_log FOR INSERT TO faceaccess_subscription_admin_owner
    WITH CHECK ((actor_type='USER' AND actor_user_id IS NOT NULL AND ip_address IS NULL
        AND request_id<>'00000000-0000-0000-0000-000000000000'
        AND faceaccess_auth_internal.entitlement_audit_shape(action,target_type,outcome,target_id,metadata)) IS TRUE);
CREATE POLICY entitlement_audit_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (NOT starts_with(action,'admin_entitlement_') OR current_user='faceaccess_subscription_admin_owner');
CREATE POLICY entitlement_audit_update_guard ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (NOT starts_with(action,'admin_entitlement_')) WITH CHECK (NOT starts_with(action,'admin_entitlement_'));
CREATE POLICY entitlement_audit_delete_guard ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (NOT starts_with(action,'admin_entitlement_'));
CREATE UNIQUE INDEX entitlement_success_request_idx ON faceaccess.audit_log (organization_id,request_id)
    WHERE starts_with(action,'admin_entitlement_') AND outcome='SUCCESS';

CREATE FUNCTION faceaccess_auth_internal.entitlement_audit(p_org bigint,p_actor bigint,p_request uuid,p_kind text,
    p_action text,p_target bigint,p_meta jsonb)
RETURNS void LANGUAGE sql SET search_path=pg_catalog,pg_temp AS $body$
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,occurred_at,request_id,metadata)
    VALUES(p_org,'USER',p_actor,p_action,p_kind,p_target,CASE WHEN p_target IS NULL THEN 'DENIED' ELSE 'SUCCESS' END,
        clock_timestamp(),p_request,coalesce(p_meta,'{"reason":"not_authorized"}'::jsonb));
$body$;

CREATE FUNCTION faceaccess_auth_internal.entitlement_rows(p_org bigint,p_kind text,p_now timestamptz)
RETURNS TABLE(id bigint,user_id bigint,plan_id bigint,name text,is_active boolean,derived_state text,payload jsonb)
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT p.plan_id,NULL::bigint,p.plan_id,p.name,p.is_active,NULL::text,
        jsonb_build_object('plan_id',p.plan_id,'name',p.name,'description',p.description,'duration_days',p.duration_days,
            'price',p.price::text,'currency_code',p.currency_code,'is_active',p.is_active,'retired_at',p.deleted_at,'updated_at',p.updated_at)
    FROM faceaccess.access_plan p WHERE p_kind='access_plan' AND p.organization_id=p_org
    UNION ALL
    SELECT t.user_access_plan_id,t.user_id,t.plan_id,NULL::text,NULL::boolean,s.state,
        jsonb_build_object('user_access_plan_id',t.user_access_plan_id,'user_id',t.user_id,'plan_id',t.plan_id,'start_at',t.start_at,
            'end_at',t.end_at,'status',t.status,'derived_state',s.state,'assigned_by',t.assigned_by,'assigned_at',t.assigned_at,'updated_at',t.updated_at)
    FROM faceaccess.user_access_plan t CROSS JOIN LATERAL (
        SELECT CASE WHEN t.status<>'ACTIVE' THEN t.status WHEN t.start_at>p_now THEN 'SCHEDULED'
            WHEN t.end_at<=p_now THEN 'EXPIRED' ELSE 'CURRENT' END AS state
    ) s WHERE p_kind='user_access_plan' AND t.organization_id=p_org;
$body$;

CREATE FUNCTION faceaccess_auth_internal.entitlement_write_allowed(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,p_cap text)
RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT EXISTS (SELECT FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp) a
        WHERE p_cap=ANY(a.capabilities) AND clock_timestamp()<a.verified_at+interval '5 minutes');
$body$;

CREATE FUNCTION faceaccess_api.admin_entitlement_read(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,p_kind text,
    p_id bigint,p_after bigint,p_prefix text,p_active boolean,p_user bigint,p_plan bigint,p_state text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE actor record; request uuid := gen_random_uuid(); moment timestamptz; result jsonb;
BEGIN
    IF (p_kind IN ('access_plan','user_access_plan')) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,request);
    SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF (CASE WHEN p_kind='access_plan' THEN 'manage_access_plans' ELSE 'manage_subscriptions' END)=ANY(actor.capabilities) THEN
        moment := clock_timestamp();
        IF p_id IS NOT NULL THEN
            SELECT r.payload INTO result FROM faceaccess_auth_internal.entitlement_rows(p_org,p_kind,moment) r WHERE r.id=p_id;
        ELSIF p_after>=0 AND (p_prefix IS NULL OR (length(p_prefix) BETWEEN 1 AND 100
            AND p_prefix !~ '[[:cntrl:]]' AND p_prefix ~ '[^[:space:]]'))
            AND (p_state IS NULL OR p_state IN ('SCHEDULED','CURRENT','EXPIRED','SUSPENDED','REVOKED')) THEN
            WITH page AS MATERIALIZED (
                SELECT r.id,r.payload FROM faceaccess_auth_internal.entitlement_rows(p_org,p_kind,moment) r
                WHERE r.id>p_after AND (p_active IS NULL OR r.is_active=p_active)
                    AND (p_user IS NULL OR r.user_id=p_user) AND (p_plan IS NULL OR r.plan_id=p_plan)
                    AND (p_state IS NULL OR r.derived_state=p_state)
                    AND (p_prefix IS NULL OR starts_with(lower(r.name),lower(btrim(p_prefix))))
                ORDER BY r.id LIMIT 51
            )
            SELECT jsonb_build_object('items',coalesce(jsonb_agg(payload ORDER BY id),'[]'::jsonb),
                'next_after',CASE WHEN (SELECT count(*) FROM page)>50 THEN max(id) END) INTO result
            FROM (SELECT * FROM page ORDER BY id LIMIT 50) visible;
        END IF;
    END IF;
    IF result IS NULL THEN
        PERFORM faceaccess_auth_internal.entitlement_audit(p_org,p_actor,request,p_kind,
            CASE WHEN p_kind='access_plan' THEN 'admin_entitlement_plan_read' ELSE 'admin_entitlement_term_read' END,NULL,NULL);
    END IF;
    RETURN result;
END;
$body$;

CREATE FUNCTION faceaccess_api.admin_access_plan_change(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,p_op text,
    p_request uuid,p_plan bigint,p_expected timestamptz,p_name text,p_description text,p_days integer,p_price text,p_currency text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE
    actor record; plan record; plan_key bigint; moment timestamptz; fields text[]; result jsonb;
    new_name text := btrim(p_name); new_description text := btrim(p_description); new_price numeric(10,2);
BEGIN
    IF p_request IS NULL OR p_request='00000000-0000-0000-0000-000000000000'
        OR (p_op IN ('create','update','retire')) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_request);
    SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
    IF NOT FOUND THEN RETURN NULL; END IF;
    <<mutation>> BEGIN
        IF ('manage_access_plans'=ANY(actor.capabilities) AND clock_timestamp()<actor.verified_at+interval '5 minutes') IS NOT TRUE
            OR EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id=p_org AND a.request_id=p_request
                AND starts_with(a.action,'admin_entitlement_') AND a.outcome='SUCCESS') THEN EXIT mutation; END IF;
        IF p_op<>'retire' THEN
            IF (length(new_name) BETWEEN 1 AND 100 AND new_name !~ '[[:cntrl:]]' AND new_name ~ '[^[:space:]]') IS NOT TRUE
                OR p_description IS NOT NULL AND (length(new_description)>255 OR p_description ~ '[[:cntrl:]]')
                OR p_days<=0 OR (p_price IS NULL)<>(p_currency IS NULL)
                OR p_price IS NOT NULL AND (p_price !~ '^[0-9]{1,8}(\.[0-9]{1,2})?$' OR p_currency !~ '^[A-Z]{3}$')
            THEN EXIT mutation; END IF;
            new_price := p_price::numeric(10,2);
        END IF;
        IF p_op='create' THEN
            INSERT INTO faceaccess.access_plan(organization_id,name,description,duration_days,price,currency_code,updated_at)
            VALUES(p_org,new_name,new_description,p_days,new_price,p_currency,clock_timestamp())
            ON CONFLICT (organization_id,name) DO NOTHING RETURNING plan_id INTO plan_key;
            IF plan_key IS NULL THEN EXIT mutation; END IF;
            fields := ARRAY['name','description','duration_days','price','currency_code'];
        ELSE
            SELECT name,description,duration_days,price,currency_code,updated_at INTO plan FROM faceaccess.access_plan
            WHERE organization_id=p_org AND plan_id=p_plan AND is_active AND deleted_at IS NULL FOR UPDATE;
            IF NOT FOUND OR plan.updated_at IS DISTINCT FROM p_expected THEN EXIT mutation; END IF;
            moment := clock_timestamp();
            IF p_op='retire' THEN
                IF EXISTS (SELECT FROM faceaccess.user_access_plan t WHERE t.organization_id=p_org AND t.plan_id=p_plan
                    AND t.status<>'REVOKED' AND (t.end_at IS NULL OR t.end_at>moment)) THEN EXIT mutation; END IF;
                UPDATE faceaccess.access_plan SET is_active=false,deleted_at=moment,updated_at=greatest(moment,plan.updated_at+interval '1 microsecond')
                WHERE organization_id=p_org AND plan_id=p_plan;
                fields := ARRAY['is_active','retired_at'];
            ELSE
                fields := array_remove(ARRAY[CASE WHEN plan.name IS DISTINCT FROM new_name THEN 'name' END,
                    CASE WHEN plan.description IS DISTINCT FROM new_description THEN 'description' END,
                    CASE WHEN plan.duration_days IS DISTINCT FROM p_days THEN 'duration_days' END,
                    CASE WHEN plan.price IS DISTINCT FROM new_price THEN 'price' END,
                    CASE WHEN plan.currency_code IS DISTINCT FROM p_currency THEN 'currency_code' END],NULL);
                IF cardinality(fields)=0 THEN EXIT mutation; END IF;
                BEGIN
                    UPDATE faceaccess.access_plan SET name=new_name,description=new_description,duration_days=p_days,
                        price=new_price,currency_code=p_currency,updated_at=greatest(moment,plan.updated_at+interval '1 microsecond')
                    WHERE organization_id=p_org AND plan_id=p_plan;
                EXCEPTION WHEN unique_violation THEN EXIT mutation;
                END;
            END IF;
            IF NOT FOUND THEN RAISE EXCEPTION 'Plan mutation did not complete'; END IF;
            plan_key := p_plan;
        END IF;
        IF NOT faceaccess_auth_internal.entitlement_write_allowed(p_org,p_sid,p_actor,p_exp,'manage_access_plans') THEN
            RAISE EXCEPTION 'Plan authorization expired';
        END IF;
        SELECT r.payload INTO result FROM faceaccess_auth_internal.entitlement_rows(p_org,'access_plan',clock_timestamp()) r WHERE r.id=plan_key;
        IF result IS NULL THEN RAISE EXCEPTION 'Plan mutation did not complete'; END IF;
    END mutation;
    PERFORM faceaccess_auth_internal.entitlement_audit(p_org,p_actor,p_request,'access_plan','admin_entitlement_plan_'||p_op,
        CASE WHEN result IS NOT NULL THEN plan_key END,
        CASE WHEN result IS NOT NULL THEN jsonb_build_object('fields',fields,'active',p_op<>'retire') END);
    RETURN result;
END;
$body$;

CREATE FUNCTION faceaccess_api.admin_subscription_change(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,p_op text,
    p_request uuid,p_term bigint,p_expected timestamptz,p_user bigint,p_plan bigint,p_start timestamptz,p_end timestamptz,p_close boolean)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='5s' SET timezone='UTC' AS $body$
DECLARE
    actor record; term record; user_key bigint := p_user; plan_key bigint := p_plan; term_key bigint; days integer;
    moment timestamptz; starts timestamptz; ends timestamptz; new_status text := 'ACTIVE'; closed boolean := false; result jsonb;
    prior_status text;
BEGIN
    IF p_request IS NULL OR p_request='00000000-0000-0000-0000-000000000000'
        OR (p_op IN ('create','renew','suspend','revoke')) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_request);
    SELECT * INTO actor FROM faceaccess_auth_internal.role_admin_live(p_org,p_sid,p_actor,p_exp);
    IF NOT FOUND THEN RETURN NULL; END IF;
    <<mutation>> BEGIN
        IF ('manage_subscriptions'=ANY(actor.capabilities) AND clock_timestamp()<actor.verified_at+interval '5 minutes') IS NOT TRUE
            OR EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id=p_org AND a.request_id=p_request
                AND starts_with(a.action,'admin_entitlement_') AND a.outcome='SUCCESS') THEN EXIT mutation; END IF;
        IF p_op='renew' THEN
            SELECT user_id,plan_id INTO user_key,plan_key FROM faceaccess.user_access_plan
            WHERE organization_id=p_org AND user_access_plan_id=p_term;
            IF NOT FOUND THEN EXIT mutation; END IF;
        END IF;
        IF p_op IN ('create','renew') THEN
            PERFORM FROM faceaccess.app_user WHERE organization_id=p_org AND user_id=user_key AND is_active AND deleted_at IS NULL FOR SHARE;
            IF NOT FOUND THEN EXIT mutation; END IF;
            SELECT duration_days INTO days FROM faceaccess.access_plan
            WHERE organization_id=p_org AND plan_id=plan_key AND is_active AND deleted_at IS NULL FOR SHARE;
            IF NOT FOUND THEN EXIT mutation; END IF;
        END IF;
        IF p_op<>'create' THEN
            SELECT start_at,end_at,status,updated_at INTO term FROM faceaccess.user_access_plan
            WHERE organization_id=p_org AND user_access_plan_id=p_term AND status<>'REVOKED' FOR UPDATE;
            IF NOT FOUND OR term.updated_at IS DISTINCT FROM p_expected THEN EXIT mutation; END IF;
            prior_status := term.status;
        END IF;
        moment := clock_timestamp();
        IF p_op IN ('suspend','revoke') THEN
            IF term.end_at<=moment OR p_op='suspend' AND term.status<>'ACTIVE' THEN EXIT mutation; END IF;
            new_status := CASE WHEN p_op='suspend' THEN 'SUSPENDED' ELSE 'REVOKED' END;
            UPDATE faceaccess.user_access_plan SET status=new_status,updated_at=greatest(moment,term.updated_at+interval '1 microsecond')
            WHERE organization_id=p_org AND user_access_plan_id=p_term;
            IF NOT FOUND THEN RAISE EXCEPTION 'Subscription mutation did not complete'; END IF;
            term_key := p_term;
        ELSE
            IF p_op='renew' THEN
                IF term.status<>'ACTIVE' OR EXISTS (SELECT FROM faceaccess.user_access_plan t
                    WHERE t.organization_id=p_org AND t.user_id=user_key AND t.plan_id=plan_key
                        AND t.status<>'REVOKED' AND t.start_at>term.start_at) THEN EXIT mutation; END IF;
                closed := term.end_at IS NULL;
                IF p_close IS DISTINCT FROM closed OR closed AND term.start_at>=moment THEN EXIT mutation; END IF;
                starts := greatest(moment,term.end_at);
            ELSE
                starts := coalesce(p_start,moment);
            END IF;
            IF NOT isfinite(starts) OR starts<moment OR starts>='10000-01-01 00:00+00'::timestamptz
                OR days IS NOT NULL AND p_end IS NOT NULL THEN EXIT mutation; END IF;
            -- UTC arithmetic gives fixed elapsed days across offset and DST transitions.
            BEGIN
                ends := CASE WHEN days IS NULL THEN p_end ELSE
                    ((starts AT TIME ZONE 'UTC')+make_interval(days=>days)) AT TIME ZONE 'UTC' END;
            EXCEPTION WHEN datetime_field_overflow OR interval_field_overflow THEN EXIT mutation;
            END;
            IF ends IS NULL AND closed OR ends IS NOT NULL AND
                (NOT isfinite(ends) OR ends<=starts OR ends>='10000-01-01 00:00+00'::timestamptz) THEN EXIT mutation; END IF;
            BEGIN
                IF closed THEN
                    UPDATE faceaccess.user_access_plan SET end_at=starts,updated_at=greatest(moment,term.updated_at+interval '1 microsecond')
                    WHERE organization_id=p_org AND user_access_plan_id=p_term;
                    IF NOT FOUND THEN RAISE EXCEPTION 'Predecessor closure did not complete'; END IF;
                END IF;
                INSERT INTO faceaccess.user_access_plan(organization_id,user_id,plan_id,start_at,end_at,assigned_by,assigned_at,updated_at)
                VALUES(p_org,user_key,plan_key,starts,ends,p_actor,moment,moment) RETURNING user_access_plan_id INTO term_key;
            EXCEPTION WHEN exclusion_violation THEN EXIT mutation;
            END;
        END IF;
        IF NOT faceaccess_auth_internal.entitlement_write_allowed(p_org,p_sid,p_actor,p_exp,'manage_subscriptions') THEN
            RAISE EXCEPTION 'Subscription authorization expired';
        END IF;
        SELECT r.payload INTO result FROM faceaccess_auth_internal.entitlement_rows(p_org,'user_access_plan',clock_timestamp()) r WHERE r.id=term_key;
        IF result IS NULL THEN RAISE EXCEPTION 'Subscription mutation did not complete'; END IF;
    END mutation;
    PERFORM faceaccess_auth_internal.entitlement_audit(p_org,p_actor,p_request,'user_access_plan','admin_entitlement_term_'||p_op,
        CASE WHEN result IS NOT NULL THEN term_key END,
        CASE WHEN result IS NOT NULL THEN jsonb_build_object('status',new_status,'previous_status',prior_status,
            'predecessor_id',CASE WHEN p_op='renew' THEN p_term END,'closed_open_term',closed) END);
    RETURN result;
END;
$body$;

DO $grants$
DECLARE signature regprocedure;
BEGIN
    FOREACH signature IN ARRAY ARRAY[
        'faceaccess_auth_internal.entitlement_audit_shape(text,text,text,bigint,jsonb)'::regprocedure,
        'faceaccess_auth_internal.entitlement_audit(bigint,bigint,uuid,text,text,bigint,jsonb)'::regprocedure,
        'faceaccess_auth_internal.entitlement_rows(bigint,text,timestamptz)'::regprocedure,
        'faceaccess_auth_internal.entitlement_write_allowed(bigint,bigint,bigint,bigint,text)'::regprocedure
    ] LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',signature);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO faceaccess_subscription_admin_owner',signature);
    END LOOP;
    GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_subscription_admin_owner;
    FOREACH signature IN ARRAY ARRAY[
        'faceaccess_api.admin_entitlement_read(bigint,bigint,bigint,bigint,text,bigint,bigint,text,boolean,bigint,bigint,text)'::regprocedure,
        'faceaccess_api.admin_access_plan_change(bigint,bigint,bigint,bigint,text,uuid,bigint,timestamptz,text,text,integer,text,text)'::regprocedure,
        'faceaccess_api.admin_subscription_change(bigint,bigint,bigint,bigint,text,uuid,bigint,timestamptz,bigint,bigint,timestamptz,timestamptz,boolean)'::regprocedure
    ] LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',signature);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO faceaccess_subscription_admin',signature);
        EXECUTE format('ALTER FUNCTION %s OWNER TO faceaccess_subscription_admin_owner',signature);
    END LOOP;
    REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_subscription_admin_owner;
END;
$grants$;
