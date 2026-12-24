-- Step 56.1. The aggregate owner cannot read individual identities or gate outcomes.
GRANT USAGE ON SCHEMA faceaccess,faceaccess_api,faceaccess_auth_internal TO faceaccess_access_statistics_owner;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess.set_tenant_context(bigint),
    faceaccess_auth_internal.enter_activation(bigint,uuid),faceaccess_auth_internal.history_allowed(bigint,bigint,bigint,bigint,text),
    faceaccess_auth_internal.valid_activation_audit(text,jsonb),
    faceaccess_auth_internal.permission_zone_valid(text) TO faceaccess_access_statistics_owner;
SET LOCAL ROLE faceaccess_login_session_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.role_admin_live(bigint,bigint,bigint,bigint) TO faceaccess_access_statistics_owner;
SET LOCAL ROLE faceaccess_owner;

GRANT SELECT (organization_id,occurred_at,access_point_id,authentication_method,result)
    ON faceaccess.access_log TO faceaccess_access_statistics_owner;
GRANT INSERT (organization_id,actor_user_id,actor_type,action,target_type,outcome,request_id)
    ON faceaccess.audit_log TO faceaccess_access_statistics_owner;
CREATE POLICY step56_statistics_read ON faceaccess.access_log FOR SELECT TO faceaccess_access_statistics_owner USING (true);
CREATE POLICY step56_receipt_insert ON faceaccess.audit_log FOR INSERT TO faceaccess_access_statistics_owner
    WITH CHECK (actor_type='USER' AND actor_user_id>0 AND outcome='SUCCESS' AND request_id IS NOT NULL
        AND target_id IS NULL AND ip_address IS NULL AND metadata='{}'::jsonb
        AND action='admin_access_statistics_read' AND target_type='access_log');
CREATE POLICY step56_receipt_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (action<>'admin_access_statistics_read' OR current_user='faceaccess_access_statistics_owner');
CREATE POLICY step56_receipt_update ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (action<>'admin_access_statistics_read') WITH CHECK (action<>'admin_access_statistics_read');
CREATE POLICY step56_receipt_delete ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (action<>'admin_access_statistics_read');

CREATE FUNCTION faceaccess_api.admin_access_statistics(p_org bigint,p_sid bigint,p_actor bigint,p_exp bigint,
    p_from date,p_to date,p_zone text,p_point bigint,p_method text,p_breakdown text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='1s' SET timezone='UTC' AS $body$
DECLARE
    request uuid := gen_random_uuid();
    methods constant text[] := ARRAY['FACE','PASSWORD','MANUAL','NONE'];
    response jsonb;
BEGIN
    IF (p_org>0 AND p_from>=DATE '0001-01-01' AND p_to<=DATE '9999-12-31' AND p_from<p_to
        AND (p_point IS NULL OR p_point>0) AND (p_method IS NULL OR p_method=ANY(methods))
        AND p_breakdown IN ('none','access_point','authentication_method')
        AND length(p_zone)<=100 AND faceaccess_auth_internal.permission_zone_valid(p_zone)) IS NOT TRUE
        THEN RETURN NULL; END IF;
    IF p_to-p_from>31 THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,request);
    IF NOT faceaccess_auth_internal.history_allowed(p_org,p_sid,p_actor,p_exp,'view_access_logs') THEN RETURN NULL; END IF;

    -- The UTC guard is only an indexable envelope. The local date predicate controls inclusion.
    WITH candidates AS (
        SELECT timezone(p_zone,occurred_at)::date AS day,result,
            CASE p_breakdown WHEN 'access_point' THEN access_point_id
                 WHEN 'authentication_method' THEN array_position(methods,authentication_method)::bigint END AS group_id
        FROM faceaccess.access_log
        WHERE organization_id=p_org
            AND occurred_at >= p_from::timestamptz-interval '2 days'
            AND occurred_at < p_to::timestamptz+interval '2 days'
            AND (p_point IS NULL OR access_point_id=p_point)
            AND (p_method IS NULL OR authentication_method=p_method)
    ), rollups AS MATERIALIZED (
        SELECT day,group_id,count(*) AS total,count(*) FILTER (WHERE result='GRANTED') AS granted,
            count(*) FILTER (WHERE result='DENIED') AS denied
        FROM candidates WHERE day>=p_from AND day<p_to GROUP BY GROUPING SETS ((day),(group_id))
    ), daily AS (
        SELECT p_from+offset_days AS date,coalesce(r.total,0) AS total,
            coalesce(r.granted,0) AS granted,coalesce(r.denied,0) AS denied
        FROM generate_series(0,p_to-p_from-1) offset_days
        LEFT JOIN rollups r ON r.day=p_from+offset_days
    ), method_items AS (
        SELECT method AS authentication_method,coalesce(r.total,0) AS total,
            coalesce(r.granted,0) AS granted,coalesce(r.denied,0) AS denied
        FROM unnest(methods) WITH ORDINALITY AS m(method,ordinal)
        LEFT JOIN rollups r ON r.group_id=m.ordinal
    ), point_ranks AS (
        SELECT group_id AS access_point_id,total,granted,denied,
            row_number() OVER (ORDER BY total DESC,group_id) AS rank
        FROM rollups WHERE group_id IS NOT NULL
    )
    SELECT jsonb_build_object(
        'scope',jsonb_build_object('from_date',p_from,'to_date',p_to,'time_zone',p_zone,
            'access_point_id',p_point,'authentication_method',p_method,'breakdown',p_breakdown),
        'totals',jsonb_build_object('total',sum(total),'granted',sum(granted),'denied',sum(denied)),
        'daily',jsonb_agg(to_jsonb(d) ORDER BY d.date),
        'breakdown',CASE p_breakdown
            WHEN 'authentication_method' THEN jsonb_build_object('kind',p_breakdown,'items',
                (SELECT jsonb_agg(to_jsonb(m) ORDER BY array_position(methods,m.authentication_method)) FROM method_items m))
            WHEN 'access_point' THEN (SELECT jsonb_build_object('kind',p_breakdown,
                'items',coalesce(jsonb_agg(to_jsonb(r)-'rank' ORDER BY r.rank) FILTER (WHERE r.rank<=20),'[]'::jsonb),
                'other',jsonb_build_object('total',coalesce(sum(r.total) FILTER (WHERE r.rank>20),0),
                    'granted',coalesce(sum(r.granted) FILTER (WHERE r.rank>20),0),
                    'denied',coalesce(sum(r.denied) FILTER (WHERE r.rank>20),0))) FROM point_ranks r)
        END)
    INTO response FROM daily d;

    INSERT INTO faceaccess.audit_log(organization_id,actor_user_id,actor_type,action,target_type,outcome,request_id)
    VALUES(p_org,p_actor,'USER','admin_access_statistics_read','access_log','SUCCESS',request);
    IF NOT faceaccess_auth_internal.history_allowed(p_org,p_sid,p_actor,p_exp,'view_access_logs') THEN
        RAISE EXCEPTION 'Statistics authorization expired';
    END IF;
    RETURN response;
END;
$body$;
REVOKE ALL ON FUNCTION faceaccess_api.admin_access_statistics(bigint,bigint,bigint,bigint,date,date,text,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.admin_access_statistics(bigint,bigint,bigint,bigint,date,date,text,bigint,text,text) TO faceaccess_history_reader;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_access_statistics_owner;
ALTER FUNCTION faceaccess_api.admin_access_statistics(bigint,bigint,bigint,bigint,date,date,text,bigint,text,text) OWNER TO faceaccess_access_statistics_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_access_statistics_owner;
