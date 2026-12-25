-- Step 76. Committed-source polling, fenced handoff and authenticated receipt application.
GRANT USAGE ON SCHEMA faceaccess_api TO faceaccess_notify_delivery,faceaccess_notify_receipts;
GRANT USAGE ON SCHEMA faceaccess,faceaccess_api,faceaccess_auth_internal TO faceaccess_notify_delivery_owner,faceaccess_notify_receipts_owner;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess.set_tenant_context(bigint),
    faceaccess_auth_internal.enter_activation(bigint,uuid) TO faceaccess_notify_delivery_owner,faceaccess_notify_receipts_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.notification_event_allowed(bigint,bigint,bigint,text) TO faceaccess_notify_delivery_owner;
GRANT SELECT (organization_id,is_active,deleted_at) ON faceaccess.organization TO faceaccess_notify_delivery_owner;
GRANT SELECT (organization_id,user_id,role_id,is_active,deleted_at,email_encrypted,email_verified_at,phone_encrypted,phone_verified_at)
    ON faceaccess.app_user TO faceaccess_notify_delivery_owner;
GRANT SELECT (organization_id,role_id,capability_code) ON faceaccess.role_capability TO faceaccess_notify_delivery_owner;
GRANT SELECT (organization_id,user_id,channel,event_type,is_enabled,opt_in_at,consent_revision)
    ON faceaccess.notification_preference TO faceaccess_notify_delivery_owner;
GRANT SELECT (organization_id,user_access_plan_id,user_id,plan_id,start_at,end_at,status,assigned_at)
    ON faceaccess.user_access_plan TO faceaccess_notify_delivery_owner;
GRANT SELECT (organization_id,plan_id,is_active,deleted_at) ON faceaccess.access_plan TO faceaccess_notify_delivery_owner;
GRANT SELECT (organization_id,access_log_id,user_id,user_anonymized_at,occurred_at,recorded_at,result,reason_code,liveness_result)
    ON faceaccess.access_log TO faceaccess_notify_delivery_owner;
GRANT SELECT (organization_id,gate_event_id,event_type,occurred_at,recorded_at) ON faceaccess.gate_event TO faceaccess_notify_delivery_owner;
GRANT SELECT (organization_id,action,outcome,target_id,occurred_at) ON faceaccess.audit_log TO faceaccess_notify_delivery_owner;
GRANT SELECT, INSERT (organization_id,user_id,user_access_plan_id,access_log_id,gate_event_id,channel,event_type,consent_revision,
    event_at,created_at,template_key,provider_route,next_attempt_at,idempotency_key),
    UPDATE (status,next_attempt_at,claimed_until,claim_id,attempt_count,last_error_code,cancelled_at,sent_at,provider_message_id)
    ON faceaccess.notification TO faceaccess_notify_delivery_owner;
GRANT SELECT (organization_id,notification_id,channel,provider_route,provider_message_id,idempotency_key,status,created_at,sent_at,delivered_at,last_error_code),
    UPDATE (status,sent_at,delivered_at,provider_message_id,last_error_code)
    ON faceaccess.notification TO faceaccess_notify_receipts_owner;
GRANT INSERT (organization_id,notification_id,channel,provider_route,provider_event_key,delivery_status,occurred_at,error_code)
    ON faceaccess.notification_delivery_event TO faceaccess_notify_delivery_owner,faceaccess_notify_receipts_owner;
GRANT SELECT (organization_id,channel,provider_route,provider_event_key)
    ON faceaccess.notification_delivery_event TO faceaccess_notify_receipts_owner;

DO $policies$
DECLARE tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['organization','app_user','role_capability','notification_preference','user_access_plan',
        'access_plan','access_log','gate_event','notification'] LOOP
        EXECUTE format('CREATE POLICY step76_read ON faceaccess.%I FOR SELECT TO faceaccess_notify_delivery_owner USING (true)',tbl);
    END LOOP;
END;
$policies$;
CREATE POLICY step76_renewal_read ON faceaccess.audit_log FOR SELECT TO faceaccess_notify_delivery_owner
    USING (action='admin_entitlement_term_renew' AND outcome='SUCCESS');
CREATE POLICY step76_queue ON faceaccess.notification FOR INSERT TO faceaccess_notify_delivery_owner WITH CHECK (status='PENDING');
CREATE POLICY step76_delivery_write ON faceaccess.notification FOR UPDATE TO faceaccess_notify_delivery_owner
    USING (status IN ('PENDING','RETRY','PROCESSING','CANCELLED'))
    WITH CHECK (status IN ('PROCESSING','RETRY','FAILED','CANCELLED','SENT'));
CREATE POLICY step76_receipt_read ON faceaccess.notification FOR SELECT TO faceaccess_notify_receipts_owner
    USING (provider_route IS NOT NULL AND status IN ('PROCESSING','SENT','DELIVERED','FAILED','CANCELLED'));
CREATE POLICY step76_receipt_write ON faceaccess.notification FOR UPDATE TO faceaccess_notify_receipts_owner
    USING (status IN ('SENT','DELIVERED','FAILED','CANCELLED')) WITH CHECK (status IN ('SENT','DELIVERED','FAILED','CANCELLED'));
CREATE POLICY step76_event_append ON faceaccess.notification_delivery_event FOR INSERT
    TO faceaccess_notify_delivery_owner,faceaccess_notify_receipts_owner WITH CHECK (true);
CREATE POLICY step76_event_read ON faceaccess.notification_delivery_event FOR SELECT TO faceaccess_notify_receipts_owner USING (true);

CREATE INDEX step76_term_end ON faceaccess.user_access_plan(organization_id,end_at) WHERE status='ACTIVE';
CREATE INDEX step76_access_recent ON faceaccess.access_log(organization_id,recorded_at);
CREATE INDEX step76_gate_recent ON faceaccess.gate_event(organization_id,recorded_at) WHERE event_type='GATE_FAULT';
CREATE INDEX step76_renew_recent ON faceaccess.audit_log(organization_id,occurred_at)
    WHERE action='admin_entitlement_term_renew' AND outcome='SUCCESS';
CREATE INDEX step76_lease ON faceaccess.notification(organization_id,claimed_until,notification_id) WHERE status='PROCESSING';

CREATE FUNCTION faceaccess_auth_internal.step76_relevant(p_kind text,p_result text,p_reason text,p_liveness text)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $body$
    SELECT CASE p_kind WHEN 'ACCESS_GRANTED' THEN p_result='GRANTED'
        WHEN 'ACCESS_DENIED' THEN p_result='DENIED'
        WHEN 'SPOOFING_DETECTED' THEN p_result='DENIED' AND p_liveness='FAILED'
        WHEN 'SUSPICIOUS_ACCESS' THEN p_result='DENIED' AND p_reason IN ('SUSPICIOUS_ACCESS','UNKNOWN_SUBJECT','REPEATED_DENIAL')
        ELSE false END
$body$;
REVOKE ALL ON FUNCTION faceaccess_auth_internal.step76_relevant(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.step76_relevant(text,text,text,text) TO faceaccess_notify_delivery_owner;

CREATE FUNCTION faceaccess_api.generate_notifications(p_org bigint,p_email text,p_whatsapp text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET lock_timeout='1s' SET timezone='UTC' AS $body$
DECLARE moment timestamptz; inserted integer;
BEGIN
    IF p_email IS NULL AND p_whatsapp IS NULL OR coalesce(p_email,'local') !~ '^[A-Za-z0-9._-]{1,100}$'
        OR coalesce(p_whatsapp,'local') !~ '^[A-Za-z0-9._-]{1,100}$' THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,gen_random_uuid());
    IF NOT EXISTS (SELECT FROM faceaccess.organization WHERE organization_id=p_org AND is_active AND deleted_at IS NULL) THEN RETURN NULL; END IF;
    moment:=clock_timestamp();
    WITH occurrences AS (
        SELECT code, t.user_id, t.user_access_plan_id AS term, NULL::bigint AS access, NULL::bigint AS gate, due
        FROM faceaccess.user_access_plan t JOIN faceaccess.access_plan p USING (organization_id,plan_id)
        CROSS JOIN LATERAL (VALUES ('SUBSCRIPTION_EXPIRING',t.end_at-interval '24 hours'),
                                   ('SUBSCRIPTION_EXPIRED',t.end_at)) AS times(code,due)
        WHERE t.organization_id=p_org AND t.status='ACTIVE' AND p.is_active AND p.deleted_at IS NULL
          AND t.end_at>=moment-interval '24 hours' AND t.end_at<=moment+interval '24 hours'
          AND (code<>'SUBSCRIPTION_EXPIRING' OR t.end_at>moment)
          AND NOT EXISTS (SELECT FROM faceaccess.user_access_plan next WHERE next.organization_id=p_org
              AND next.user_id=t.user_id AND next.plan_id=t.plan_id AND next.status='ACTIVE' AND next.start_at=t.end_at)
        UNION ALL
        SELECT 'SUBSCRIPTION_RENEWED',t.user_id,t.user_access_plan_id,NULL,NULL,a.occurred_at
        FROM faceaccess.audit_log a JOIN faceaccess.user_access_plan t ON t.organization_id=a.organization_id AND t.user_access_plan_id=a.target_id
        WHERE a.organization_id=p_org AND a.action='admin_entitlement_term_renew' AND a.outcome='SUCCESS' AND t.status='ACTIVE'
            AND a.occurred_at>=moment-interval '24 hours'
        UNION ALL
        SELECT code,CASE WHEN code IN ('ACCESS_GRANTED','ACCESS_DENIED') THEN a.user_id END,NULL,a.access_log_id,NULL,a.occurred_at
        FROM faceaccess.access_log a CROSS JOIN unnest(ARRAY['ACCESS_GRANTED','ACCESS_DENIED','SUSPICIOUS_ACCESS','SPOOFING_DETECTED']) AS code
        WHERE a.organization_id=p_org AND a.recorded_at>=moment-interval '24 hours'
            AND (code NOT IN ('ACCESS_GRANTED','ACCESS_DENIED') OR a.user_id IS NOT NULL AND a.user_anonymized_at IS NULL)
            AND faceaccess_auth_internal.step76_relevant(code,a.result,a.reason_code,a.liveness_result)
        UNION ALL
        SELECT 'GATE_FAULT',NULL,NULL,NULL,gate_event_id,occurred_at FROM faceaccess.gate_event
          WHERE organization_id=p_org AND event_type='GATE_FAULT' AND recorded_at>=moment-interval '24 hours'
    ), eligible AS (
        SELECT e.*,p.user_id AS recipient,p.channel,p.consent_revision,
           CASE p.channel WHEN 'EMAIL' THEN p_email ELSE p_whatsapp END AS route,
           encode(sha256(convert_to(jsonb_build_array(p_org,p.user_id,p.channel,e.code,coalesce(e.term,e.access,e.gate),e.due)::text,'UTF8')),'hex') AS occurrence
        FROM occurrences e
        JOIN faceaccess.notification_preference p ON p.organization_id=p_org AND p.event_type=e.code AND p.is_enabled
            AND p.opt_in_at<=e.due AND (e.user_id IS NULL OR e.user_id=p.user_id)
        JOIN faceaccess.app_user u ON u.organization_id=p.organization_id AND u.user_id=p.user_id AND u.is_active AND u.deleted_at IS NULL
        WHERE e.due BETWEEN moment-interval '24 hours' AND moment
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

CREATE FUNCTION faceaccess_api.claim_notification(p_org bigint,p_claim uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET lock_timeout='1s' AS $body$
DECLARE moment timestamptz; selected bigint;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_claim);
    moment:=clock_timestamp();
    WITH expired AS (SELECT notification_id FROM faceaccess.notification WHERE organization_id=p_org
        AND status='PROCESSING' AND claimed_until<=moment ORDER BY claimed_until LIMIT 100)
    UPDATE faceaccess.notification n SET status=CASE WHEN n.last_error_code='HANDOFF_STARTED' THEN 'FAILED' ELSE 'RETRY' END,
        last_error_code=CASE WHEN n.last_error_code='HANDOFF_STARTED' THEN 'OUTCOME_UNKNOWN' ELSE 'LEASE_EXPIRED' END,
        next_attempt_at=CASE WHEN n.last_error_code='HANDOFF_STARTED' THEN NULL ELSE moment END,claim_id=NULL,claimed_until=NULL
    FROM expired e WHERE n.organization_id=p_org AND n.notification_id=e.notification_id;
    UPDATE faceaccess.notification SET status='PROCESSING',claimed_until=moment+interval '30 seconds',claim_id=p_claim,
        next_attempt_at=NULL,last_error_code=NULL
    WHERE organization_id=p_org AND notification_id=(SELECT notification_id FROM faceaccess.notification WHERE organization_id=p_org
         AND status IN ('PENDING','RETRY') AND next_attempt_at<=moment AND attempt_count<3 ORDER BY next_attempt_at,notification_id LIMIT 1)
    RETURNING notification_id INTO selected;
    RETURN CASE WHEN selected IS NOT NULL THEN jsonb_build_object('notification_id',selected) END;
END;
$body$;

CREATE FUNCTION faceaccess_api.prepare_notification(p_org bigint,p_id bigint,p_claim uuid,p_email text,p_whatsapp text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET lock_timeout='1s' AS $body$
DECLARE job faceaccess.notification%ROWTYPE; envelope bytea; moment timestamptz; relevant boolean;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_claim);
    moment:=clock_timestamp();
    SELECT * INTO job FROM faceaccess.notification WHERE organization_id=p_org AND notification_id=p_id AND claim_id=p_claim
        AND status='PROCESSING' AND claimed_until>moment AND last_error_code IS NULL FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    SELECT CASE job.channel WHEN 'EMAIL' THEN u.email_encrypted ELSE u.phone_encrypted END INTO envelope
    FROM faceaccess.notification_preference p JOIN faceaccess.app_user u USING (organization_id,user_id)
    JOIN faceaccess.organization o USING (organization_id)
    WHERE p.organization_id=p_org AND p.user_id=job.user_id AND p.channel=job.channel AND p.event_type=job.event_type
      AND p.is_enabled AND p.consent_revision=job.consent_revision AND o.is_active AND o.deleted_at IS NULL
      AND u.is_active AND u.deleted_at IS NULL AND
      (CASE job.channel WHEN 'EMAIL' THEN u.email_verified_at IS NOT NULL AND job.provider_route=p_email
             ELSE u.phone_verified_at IS NOT NULL AND job.provider_route=p_whatsapp END)
      AND faceaccess_auth_internal.notification_event_allowed(p_org,u.user_id,u.role_id,job.event_type);
    IF job.user_access_plan_id IS NOT NULL THEN
        SELECT EXISTS (SELECT FROM faceaccess.user_access_plan t JOIN faceaccess.access_plan p USING (organization_id,plan_id)
          WHERE t.organization_id=p_org AND t.user_access_plan_id=job.user_access_plan_id AND t.user_id=job.user_id
            AND t.status='ACTIVE' AND p.is_active AND p.deleted_at IS NULL AND CASE job.event_type
            WHEN 'SUBSCRIPTION_RENEWED' THEN EXISTS (SELECT FROM faceaccess.audit_log a WHERE a.organization_id=p_org
                AND a.action='admin_entitlement_term_renew' AND a.outcome='SUCCESS' AND a.target_id=t.user_access_plan_id
                AND a.occurred_at=job.event_at)
            ELSE (CASE job.event_type WHEN 'SUBSCRIPTION_EXPIRING' THEN t.end_at>moment AND job.event_at=t.end_at-interval '24 hours'
                WHEN 'SUBSCRIPTION_EXPIRED' THEN t.end_at<=moment AND job.event_at=t.end_at ELSE false END)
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
    IF envelope IS NULL OR NOT relevant OR job.event_at<moment-interval '24 hours' THEN
        UPDATE faceaccess.notification SET status='CANCELLED',cancelled_at=moment,claim_id=NULL,claimed_until=NULL
            WHERE organization_id=p_org AND notification_id=p_id;
        RETURN NULL;
    END IF;
    UPDATE faceaccess.notification SET attempt_count=attempt_count+1,last_error_code='HANDOFF_STARTED'
        WHERE organization_id=p_org AND notification_id=p_id;
    RETURN jsonb_build_object('user_id',job.user_id,'channel',job.channel,'event_type',job.event_type,'route',job.provider_route,
        'correlation',job.idempotency_key,'envelope',replace(encode(envelope,'base64'),E'\n',''));
END;
$body$;

CREATE FUNCTION faceaccess_api.finish_notification(p_org bigint,p_id bigint,p_claim uuid,p_outcome text,p_message text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET lock_timeout='1s' AS $body$
DECLARE job faceaccess.notification%ROWTYPE; moment timestamptz; result text;
BEGIN
    IF (p_outcome IN ('ACCEPTED','RETRY','REJECTED','UNKNOWN') AND
         CASE WHEN p_outcome='ACCEPTED' THEN p_message ~ '^[A-Za-z0-9._@:=+-]{1,255}$' ELSE p_message IS NULL END) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,p_claim);
    moment:=clock_timestamp();
    SELECT * INTO job FROM faceaccess.notification WHERE organization_id=p_org AND notification_id=p_id
        AND status='PROCESSING' AND claim_id=p_claim AND claimed_until>moment AND last_error_code='HANDOFF_STARTED' FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    result:=CASE WHEN p_outcome='ACCEPTED' THEN 'SENT' WHEN p_outcome='RETRY' AND job.attempt_count<3 THEN 'RETRY' ELSE 'FAILED' END;
    UPDATE faceaccess.notification SET status=result,claim_id=NULL,claimed_until=NULL,
        next_attempt_at=CASE WHEN result='RETRY' THEN moment+make_interval(mins=>CASE job.attempt_count WHEN 1 THEN 1 ELSE 5 END) END,
        sent_at=CASE WHEN result='SENT' THEN moment END,provider_message_id=p_message,
        last_error_code=CASE p_outcome WHEN 'ACCEPTED' THEN NULL WHEN 'UNKNOWN' THEN 'OUTCOME_UNKNOWN'
            WHEN 'RETRY' THEN 'PROVIDER_TRANSIENT' ELSE 'PROVIDER_REJECTED' END
        WHERE organization_id=p_org AND notification_id=p_id;
    IF result='SENT' THEN
        INSERT INTO faceaccess.notification_delivery_event(organization_id,notification_id,channel,provider_route,provider_event_key,delivery_status)
        VALUES(p_org,p_id,job.channel,job.provider_route,'handoff:'||p_claim::text,'ACCEPTED');
    END IF;
    RETURN jsonb_build_object('status',result);
END;
$body$;

CREATE FUNCTION faceaccess_api.record_notification_receipt(p_org bigint,p_channel text,p_route text,p_occurrence text,p_message text,p_event text,p_status text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET lock_timeout='1s' AS $body$
DECLARE job record; moment timestamptz; inserted integer;
BEGIN
    IF (p_channel IN ('EMAIL','WHATSAPP') AND p_occurrence ~ '^[a-f0-9]{64}$' AND p_message ~ '^[A-Za-z0-9._@:=+-]{1,255}$'
        AND p_event ~ '^provider:[a-f0-9]{64}$' AND p_status IN ('ACCEPTED','SENT','DELIVERED','READ','FAILED','BOUNCED')) IS NOT TRUE THEN RETURN NULL; END IF;
    PERFORM faceaccess_auth_internal.enter_activation(p_org,gen_random_uuid());
    SELECT notification_id,status,sent_at,last_error_code,provider_message_id INTO job
        FROM faceaccess.notification WHERE organization_id=p_org AND channel=p_channel AND provider_route=p_route
            AND idempotency_key=p_occurrence;
    IF NOT FOUND OR job.status='PROCESSING' THEN RETURN NULL; END IF;
    IF job.status='CANCELLED' AND job.provider_message_id IS NULL
        AND job.last_error_code IS DISTINCT FROM 'HANDOFF_STARTED' THEN RETURN NULL; END IF;
    IF job.provider_message_id IS NOT NULL AND job.provider_message_id<>p_message THEN RETURN NULL; END IF;
    IF job.status='FAILED' AND job.provider_message_id IS NULL AND job.last_error_code<>'OUTCOME_UNKNOWN' THEN RETURN NULL; END IF;
    moment:=clock_timestamp();
    INSERT INTO faceaccess.notification_delivery_event(organization_id,notification_id,channel,provider_route,provider_event_key,delivery_status)
        VALUES(p_org,job.notification_id,p_channel,p_route,p_event,p_status)
        ON CONFLICT (organization_id,channel,provider_route,provider_event_key) DO NOTHING;
    GET DIAGNOSTICS inserted=ROW_COUNT;
    IF inserted=1 THEN
        UPDATE faceaccess.notification SET
           status=CASE WHEN job.status IN ('CANCELLED','DELIVERED') THEN job.status WHEN p_status IN ('READ','DELIVERED') THEN 'DELIVERED'
             WHEN p_status IN ('FAILED','BOUNCED') OR job.status='FAILED' AND job.provider_message_id IS NOT NULL THEN 'FAILED' ELSE 'SENT' END,
           sent_at=coalesce(job.sent_at,CASE WHEN p_status IN ('ACCEPTED','SENT','DELIVERED','READ') THEN moment END),
           delivered_at=CASE WHEN p_status IN ('DELIVERED','READ') THEN coalesce(delivered_at,moment) ELSE delivered_at END,
           provider_message_id=p_message
          WHERE organization_id=p_org AND notification_id=job.notification_id;
    END IF;
    RETURN jsonb_build_object('recorded',inserted=1);
END;
$body$;

DO $grants$
DECLARE entry record;
BEGIN
    FOR entry IN SELECT * FROM (VALUES
      ('generate_notifications(bigint,text,text)','faceaccess_notify_delivery'),
      ('claim_notification(bigint,uuid)','faceaccess_notify_delivery'),
      ('prepare_notification(bigint,bigint,uuid,text,text)','faceaccess_notify_delivery'),
      ('finish_notification(bigint,bigint,uuid,text,text)','faceaccess_notify_delivery'),
      ('record_notification_receipt(bigint,text,text,text,text,text,text)','faceaccess_notify_receipts')
    ) AS items(signature,service) LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION faceaccess_api.%s FROM PUBLIC',entry.signature);
        EXECUTE format('GRANT EXECUTE ON FUNCTION faceaccess_api.%s TO %I',entry.signature,entry.service);
        EXECUTE format('GRANT CREATE ON SCHEMA faceaccess_api TO %I',entry.service||'_owner');
        EXECUTE format('ALTER FUNCTION faceaccess_api.%s OWNER TO %I',entry.signature,entry.service||'_owner');
        EXECUTE format('REVOKE CREATE ON SCHEMA faceaccess_api FROM %I',entry.service||'_owner');
    END LOOP;
END;
$grants$;
