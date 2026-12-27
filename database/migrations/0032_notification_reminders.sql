-- Step 108. Tenant-specific advance reminder scheduling without changing occurrence identity.
CREATE FUNCTION faceaccess_auth_internal.notification_due(p_due timestamptz,p_end timestamptz,p_now timestamptz)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT p_due BETWEEN p_now-interval '24 hours' AND p_now AND (p_end IS NULL OR p_now<p_end)
$body$;
REVOKE ALL ON FUNCTION faceaccess_auth_internal.notification_due(timestamptz,timestamptz,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.notification_due(timestamptz,timestamptz,timestamptz)
    TO faceaccess_notify_delivery_owner;

CREATE FUNCTION faceaccess_api.generate_notifications(p_org bigint,p_email text,p_whatsapp text,p_lead integer)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='1s' SET timezone='UTC' AS $body$
DECLARE moment timestamptz; inserted integer;
BEGIN
    IF (p_lead BETWEEN 1 AND 168) IS NOT TRUE OR (p_email IS NULL AND p_whatsapp IS NULL)
        OR coalesce(p_email,'local') !~ '^[A-Za-z0-9._-]{1,100}$'
        OR coalesce(p_whatsapp,'local') !~ '^[A-Za-z0-9._-]{1,100}$' THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,gen_random_uuid());
    IF NOT EXISTS (SELECT FROM faceaccess.organization WHERE organization_id=p_org AND is_active AND deleted_at IS NULL) THEN RETURN NULL; END IF;
    moment:=clock_timestamp();
    -- Revisit jobs deferred only due to a prior lead setting. Never shorten provider backoff.
    WITH reconsider AS (
        SELECT n.notification_id FROM faceaccess.notification n
        JOIN faceaccess.user_access_plan t USING (organization_id,user_access_plan_id)
        WHERE n.organization_id=p_org AND n.event_type='SUBSCRIPTION_EXPIRING' AND n.status='RETRY'
          AND n.last_error_code='REMINDER_RESCHEDULED' AND n.next_attempt_at>moment
          AND (t.status<>'ACTIVE' OR t.end_at<=moment+make_interval(hours=>p_lead))
        ORDER BY n.notification_id LIMIT 100
    )
    UPDATE faceaccess.notification n SET next_attempt_at=moment
    FROM reconsider r WHERE n.organization_id=p_org AND n.notification_id=r.notification_id;

    WITH occurrences AS (
        SELECT code, t.user_id, t.user_access_plan_id AS term, NULL::bigint AS access, NULL::bigint AS gate, due,
               CASE WHEN code='SUBSCRIPTION_EXPIRING' THEN t.end_at END AS advance_end
        FROM faceaccess.user_access_plan t JOIN faceaccess.access_plan p USING (organization_id,plan_id)
        CROSS JOIN LATERAL (VALUES ('SUBSCRIPTION_EXPIRING',t.end_at-make_interval(hours=>p_lead)),
                                   ('SUBSCRIPTION_EXPIRED',t.end_at)) AS times(code,due)
        WHERE t.organization_id=p_org AND t.status='ACTIVE' AND p.is_active AND p.deleted_at IS NULL
          AND t.end_at>=moment-interval '24 hours' AND t.end_at<=moment+make_interval(hours=>p_lead)
          AND (code<>'SUBSCRIPTION_EXPIRING' OR t.end_at>moment)
          AND NOT EXISTS (SELECT FROM faceaccess.user_access_plan next WHERE next.organization_id=p_org
              AND next.user_id=t.user_id AND next.plan_id=t.plan_id AND next.status='ACTIVE' AND next.start_at=t.end_at)
        UNION ALL
        SELECT 'SUBSCRIPTION_RENEWED',t.user_id,t.user_access_plan_id,NULL,NULL,a.occurred_at,NULL
        FROM faceaccess.audit_log a JOIN faceaccess.user_access_plan t ON t.organization_id=a.organization_id AND t.user_access_plan_id=a.target_id
        WHERE a.organization_id=p_org AND a.action='admin_entitlement_term_renew' AND a.outcome='SUCCESS' AND t.status='ACTIVE'
            AND a.occurred_at>=moment-interval '24 hours'
        UNION ALL
        SELECT code,CASE WHEN code IN ('ACCESS_GRANTED','ACCESS_DENIED') THEN a.user_id END,NULL,a.access_log_id,NULL,a.occurred_at,NULL
        FROM faceaccess.access_log a CROSS JOIN unnest(ARRAY['ACCESS_GRANTED','ACCESS_DENIED','SUSPICIOUS_ACCESS','SPOOFING_DETECTED']) AS code
        WHERE a.organization_id=p_org AND a.recorded_at>=moment-interval '24 hours'
            AND (code NOT IN ('ACCESS_GRANTED','ACCESS_DENIED') OR a.user_id IS NOT NULL AND a.user_anonymized_at IS NULL)
            AND faceaccess_auth_internal.step76_relevant(code,a.result,a.reason_code,a.liveness_result)
        UNION ALL
        SELECT 'GATE_FAULT',NULL,NULL,NULL,gate_event_id,occurred_at,NULL FROM faceaccess.gate_event
          WHERE organization_id=p_org AND event_type='GATE_FAULT' AND recorded_at>=moment-interval '24 hours'
    ), eligible AS (
        SELECT e.*,p.user_id AS recipient,p.channel,p.consent_revision,
           CASE p.channel WHEN 'EMAIL' THEN p_email ELSE p_whatsapp END AS route,
           encode(sha256(convert_to(jsonb_build_array(p_org,p.user_id,p.channel,e.code,coalesce(e.term,e.access,e.gate),
               coalesce(e.advance_end-interval '24 hours',e.due))::text,'UTF8')),'hex') AS occurrence
        FROM occurrences e
        JOIN faceaccess.notification_preference p ON p.organization_id=p_org AND p.event_type=e.code AND p.is_enabled
            AND p.opt_in_at<=e.due AND (e.user_id IS NULL OR e.user_id=p.user_id)
        JOIN faceaccess.app_user u ON u.organization_id=p.organization_id AND u.user_id=p.user_id AND u.is_active AND u.deleted_at IS NULL
        WHERE faceaccess_auth_internal.notification_due(e.due,e.advance_end,moment)
            AND (CASE p.channel WHEN 'EMAIL' THEN p_email IS NOT NULL AND u.email_verified_at IS NOT NULL
                ELSE p_whatsapp IS NOT NULL AND u.phone_verified_at IS NOT NULL END)
            AND faceaccess_auth_internal.notification_event_allowed(p_org,u.user_id,u.role_id,e.code)
    )
    INSERT INTO faceaccess.notification(organization_id,user_id,user_access_plan_id,access_log_id,gate_event_id,channel,event_type,
        consent_revision,event_at,created_at,template_key,provider_route,next_attempt_at,idempotency_key)
    SELECT p_org,e.recipient,e.term,e.access,e.gate,e.channel,e.code,e.consent_revision,e.due,moment,lower(e.code),e.route,moment,e.occurrence
      FROM eligible e WHERE NOT EXISTS (SELECT FROM faceaccess.notification n WHERE n.organization_id=p_org AND n.idempotency_key=e.occurrence)
      ORDER BY e.due,e.occurrence LIMIT 100 ON CONFLICT (organization_id,idempotency_key) DO NOTHING;
    GET DIAGNOSTICS inserted=ROW_COUNT;
    RETURN jsonb_build_object('inserted',inserted);
END;
$body$;

CREATE FUNCTION faceaccess_api.prepare_notification(p_org bigint,p_id bigint,p_claim uuid,p_email text,p_whatsapp text,p_lead integer)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET lock_timeout='1s' SET timezone='UTC' AS $body$
DECLARE job faceaccess.notification%ROWTYPE; envelope bytea; moment timestamptz;
    relevant boolean; due timestamptz; advance_end timestamptz; opted_in timestamptz;
BEGIN
    IF (p_lead BETWEEN 1 AND 168) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_claim);
    moment:=clock_timestamp();
    SELECT * INTO job FROM faceaccess.notification WHERE organization_id=p_org AND notification_id=p_id AND claim_id=p_claim
        AND status='PROCESSING' AND claimed_until>moment AND last_error_code IS NULL FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    SELECT CASE job.channel WHEN 'EMAIL' THEN u.email_encrypted ELSE u.phone_encrypted END,p.opt_in_at INTO envelope,opted_in
    FROM faceaccess.notification_preference p JOIN faceaccess.app_user u USING (organization_id,user_id)
    JOIN faceaccess.organization o USING (organization_id)
    WHERE p.organization_id=p_org AND p.user_id=job.user_id AND p.channel=job.channel AND p.event_type=job.event_type
      AND p.is_enabled AND p.consent_revision=job.consent_revision AND o.is_active AND o.deleted_at IS NULL
      AND u.is_active AND u.deleted_at IS NULL AND
      (CASE job.channel WHEN 'EMAIL' THEN u.email_verified_at IS NOT NULL AND job.provider_route=p_email
             ELSE u.phone_verified_at IS NOT NULL AND job.provider_route=p_whatsapp END)
      AND faceaccess_auth_internal.notification_event_allowed(p_org,u.user_id,u.role_id,job.event_type);
    due:=job.event_at;
    IF job.event_type='SUBSCRIPTION_EXPIRING' THEN
        -- Compare against the same legacy-compatible identity regardless of the configured lead.
        SELECT t.end_at INTO advance_end FROM faceaccess.user_access_plan t JOIN faceaccess.access_plan p
          USING (organization_id,plan_id)
        WHERE t.organization_id=p_org AND t.user_access_plan_id=job.user_access_plan_id AND t.user_id=job.user_id
          AND t.status='ACTIVE' AND p.is_active AND p.deleted_at IS NULL AND t.end_at>moment
          AND job.idempotency_key=encode(sha256(convert_to(jsonb_build_array(p_org,job.user_id,job.channel,
              job.event_type,t.user_access_plan_id,t.end_at-interval '24 hours')::text,'UTF8')),'hex')
          AND NOT EXISTS (SELECT FROM faceaccess.user_access_plan next WHERE next.organization_id=p_org
              AND next.user_id=t.user_id AND next.plan_id=t.plan_id AND next.status='ACTIVE' AND next.start_at=t.end_at);
        due:=advance_end-make_interval(hours=>p_lead);
        relevant:=advance_end IS NOT NULL AND opted_in<=due;
        IF envelope IS NOT NULL AND relevant AND due>moment THEN
            UPDATE faceaccess.notification SET status='RETRY',next_attempt_at=due,last_error_code='REMINDER_RESCHEDULED',
                claim_id=NULL,claimed_until=NULL WHERE organization_id=p_org AND notification_id=p_id;
            RETURN NULL;
        END IF;
    ELSIF job.user_access_plan_id IS NOT NULL THEN
        SELECT EXISTS (SELECT FROM faceaccess.user_access_plan t JOIN faceaccess.access_plan p USING (organization_id,plan_id)
          WHERE t.organization_id=p_org AND t.user_access_plan_id=job.user_access_plan_id AND t.user_id=job.user_id
            AND t.status='ACTIVE' AND p.is_active AND p.deleted_at IS NULL AND CASE job.event_type
            WHEN 'SUBSCRIPTION_RENEWED' THEN EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id=p_org
                AND a.action='admin_entitlement_term_renew' AND a.outcome='SUCCESS' AND a.target_id=t.user_access_plan_id
                AND a.occurred_at=job.event_at)
            ELSE (job.event_type='SUBSCRIPTION_EXPIRED' AND t.end_at<=moment AND job.event_at=t.end_at)
                AND NOT EXISTS (SELECT FROM faceaccess.user_access_plan next WHERE next.organization_id=p_org
                  AND next.user_id=t.user_id AND next.plan_id=t.plan_id AND next.status='ACTIVE' AND next.start_at=t.end_at)
            END) INTO relevant;
    ELSIF job.access_log_id IS NOT NULL THEN
        SELECT EXISTS (SELECT FROM faceaccess.access_log a WHERE a.organization_id=p_org AND a.access_log_id=job.access_log_id
            AND a.occurred_at=job.event_at
            AND (job.event_type NOT IN ('ACCESS_GRANTED','ACCESS_DENIED') OR a.user_id=job.user_id AND a.user_anonymized_at IS NULL)
            AND faceaccess_auth_internal.step76_relevant(job.event_type,a.result,a.reason_code,a.liveness_result)) INTO relevant;
    ELSE
        SELECT EXISTS (SELECT FROM faceaccess.gate_event WHERE organization_id=p_org AND gate_event_id=job.gate_event_id
            AND event_type='GATE_FAULT' AND occurred_at=job.event_at AND job.event_type='GATE_FAULT') INTO relevant;
    END IF;
    IF envelope IS NULL OR relevant IS NOT TRUE
        OR faceaccess_auth_internal.notification_due(due,advance_end,moment) IS NOT TRUE THEN
        UPDATE faceaccess.notification SET status='CANCELLED',cancelled_at=moment,claim_id=NULL,claimed_until=NULL
            WHERE organization_id=p_org AND notification_id=p_id;
        RETURN NULL;
    END IF;
    UPDATE faceaccess.notification SET attempt_count=attempt_count+1,last_error_code='HANDOFF_STARTED'
        WHERE organization_id=p_org AND notification_id=p_id;
    RETURN jsonb_build_object('user_id',job.user_id,'channel',job.channel,'event_type',job.event_type,'route',job.provider_route,
        'correlation',job.idempotency_key,'expires_on',to_char(advance_end,'YYYY-MM-DD'),
        'envelope',replace(encode(envelope,'base64'),E'\n',''));
END;
$body$;

GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_notify_delivery_owner;
SET LOCAL ROLE faceaccess_notify_delivery_owner;
-- Keep the existing three- and five-argument entry points at the default lead.
CREATE OR REPLACE FUNCTION faceaccess_api.generate_notifications(p_org bigint,p_email text,p_whatsapp text)
RETURNS jsonb LANGUAGE sql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $body$
    SELECT faceaccess_api.generate_notifications(p_org,p_email,p_whatsapp,24)
$body$;

CREATE OR REPLACE FUNCTION faceaccess_api.prepare_notification(p_org bigint,p_id bigint,p_claim uuid,p_email text,p_whatsapp text)
RETURNS jsonb LANGUAGE sql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $body$
    SELECT faceaccess_api.prepare_notification(p_org,p_id,p_claim,p_email,p_whatsapp,24)
$body$;

SET LOCAL ROLE faceaccess_owner;
REVOKE ALL ON FUNCTION faceaccess_api.generate_notifications(bigint,text,text,integer),
    faceaccess_api.prepare_notification(bigint,bigint,uuid,text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.generate_notifications(bigint,text,text,integer),
    faceaccess_api.prepare_notification(bigint,bigint,uuid,text,text,integer) TO faceaccess_notify_delivery;
ALTER FUNCTION faceaccess_api.generate_notifications(bigint,text,text,integer) OWNER TO faceaccess_notify_delivery_owner;
ALTER FUNCTION faceaccess_api.prepare_notification(bigint,bigint,uuid,text,text,integer) OWNER TO faceaccess_notify_delivery_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_notify_delivery_owner;
