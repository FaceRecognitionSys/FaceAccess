-- Isolated Step 120. No service may enroll an operator. Setup is a disposable observer fixture.
ALTER TABLE faceaccess.auth_session DROP CONSTRAINT auth_session_method,
    ADD CONSTRAINT auth_session_method CHECK (authentication_method='PASSWORD'
        OR authentication_method='PASSWORD_TOTP' AND mfa_verified_at IS NOT NULL
        OR authentication_method='OPERATOR_PASSWORD_TOTP' AND mfa_verified_at IS NOT NULL
            AND mfa_verified_at=created_at AND expires_at<=created_at+interval '5 minutes');

CREATE POLICY operator_create ON faceaccess.auth_session FOR INSERT TO faceaccess_login_mfa_owner
    WITH CHECK (authentication_method='OPERATOR_PASSWORD_TOTP');
CREATE POLICY operator_read ON faceaccess.auth_session FOR SELECT TO faceaccess_login_mfa_owner,faceaccess_login_session_owner
    USING (authentication_method='OPERATOR_PASSWORD_TOTP');
CREATE POLICY operator_revoke ON faceaccess.auth_session FOR UPDATE TO faceaccess_login_session_owner
    USING (authentication_method='OPERATOR_PASSWORD_TOTP') WITH CHECK (authentication_method='OPERATOR_PASSWORD_TOTP' AND revoked_at IS NOT NULL);

CREATE POLICY operator_receipts ON faceaccess.audit_log FOR SELECT TO faceaccess_login_password_owner,
    faceaccess_login_mfa_owner,faceaccess_login_session_owner USING (action LIKE 'op120!_%' ESCAPE '!');
CREATE POLICY operator_write ON faceaccess.audit_log FOR INSERT TO faceaccess_login_password_owner,
    faceaccess_login_mfa_owner,faceaccess_login_session_owner
    WITH CHECK (action LIKE 'op120!_%' ESCAPE '!' AND actor_type='SYSTEM' AND actor_user_id IS NULL
        AND target_type='app_user' AND target_id>0 AND request_id IS NOT NULL AND ip_address IS NULL);
CREATE POLICY operator_read_receipt ON faceaccess.audit_log FOR INSERT TO faceaccess_history_reader_owner
    WITH CHECK (action='op120_read' AND actor_type='USER' AND actor_user_id>0 AND target_type='access_log'
        AND target_id IS NULL AND request_id IS NOT NULL AND outcome='SUCCESS' AND metadata='{}' AND ip_address IS NULL);
CREATE POLICY operator_reserved ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (action NOT LIKE 'op120!_%' ESCAPE '!' OR CASE current_user
        WHEN 'faceaccess_login_password_owner' THEN action IN ('op120_proved','op120_password_denied')
        WHEN 'faceaccess_login_mfa_owner' THEN action IN ('op120_claim','op120_issued','op120_totp_denied')
        WHEN 'faceaccess_login_session_owner' THEN action='op120_revoked'
        WHEN 'faceaccess_history_reader_owner' THEN action='op120_read'
        ELSE false END);
CREATE POLICY operator_protect_update ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (action NOT LIKE 'op120!_%' ESCAPE '!') WITH CHECK (action NOT LIKE 'op120!_%' ESCAPE '!');
CREATE POLICY operator_protect_delete ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (action NOT LIKE 'op120!_%' ESCAPE '!');
CREATE UNIQUE INDEX operator_proof_once ON faceaccess.audit_log(organization_id,request_id,action)
    WHERE action IN ('op120_proved','op120_claim','op120_setup');
CREATE UNIQUE INDEX operator_outcome_once ON faceaccess.audit_log(organization_id,request_id)
    WHERE action IN ('op120_issued','op120_totp_denied');
CREATE INDEX operator_receipt_lookup ON faceaccess.audit_log(organization_id,target_id,action)
    WHERE action IN ('op120_setup','op120_issued');

GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.activation_envelope(bytea,text) TO faceaccess_login_session_owner;
GRANT UPDATE (revoked_at) ON faceaccess.user_credential TO faceaccess_login_session_owner;
CREATE POLICY operator_retire_factors ON faceaccess.user_credential FOR UPDATE TO faceaccess_login_session_owner
    USING (revoked_at IS NULL AND EXISTS (SELECT FROM faceaccess.audit_log a
        WHERE a.organization_id=user_credential.organization_id AND a.target_id=user_credential.user_id
          AND a.action='op120_setup' AND a.outcome='SUCCESS'
          AND user_credential.credential_id IN ((a.metadata->>'password_id')::bigint,(a.metadata->>'factor_id')::bigint)))
    WITH CHECK (revoked_at IS NOT NULL);

CREATE FUNCTION faceaccess_auth_internal.operator_binding(o bigint,u bigint)
RETURNS jsonb LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
    SELECT jsonb_build_object('purpose','operator','org',o,'user',u,'role',r.role_id,'profile','UTF8_NFC_V1',
        'password_id',p.credential_id,'factor_id',f.credential_id,'setup',a.request_id,
        'versions',jsonb_build_array(t.xmin::text,v.xmin::text,r.xmin::text,g.xmin::text,p.xmin::text,f.xmin::text))
    FROM faceaccess.organization t JOIN faceaccess.app_user v USING(organization_id)
    JOIN faceaccess.role r USING(organization_id,role_id)
    JOIN faceaccess.role_capability g USING(organization_id,role_id)
    JOIN faceaccess.user_credential p ON p.organization_id=o AND p.user_id=u AND p.credential_type='PASSWORD'
    JOIN faceaccess.user_credential f ON f.organization_id=o AND f.user_id=u AND f.credential_type='TOTP'
    JOIN faceaccess.audit_log a ON a.organization_id=o AND a.target_id=u AND a.target_type='app_user'
        AND a.action='op120_setup' AND a.outcome='SUCCESS' AND a.request_id IS NOT NULL
        AND a.metadata=jsonb_build_object('purpose','operator','role',r.role_id,'password_id',p.credential_id,
            'factor_id',f.credential_id,'profile','UTF8_NFC_V1')
    WHERE t.organization_id=o AND v.user_id=u AND t.is_active AND t.deleted_at IS NULL
        AND v.is_active AND v.deleted_at IS NULL AND r.is_system_role AND r.name='Receptionist/Operator'
        AND g.capability_code='view_access_logs' AND NOT EXISTS (SELECT FROM faceaccess.role_capability x
            WHERE x.organization_id=o AND x.role_id=r.role_id AND x.capability_code<>g.capability_code)
        AND p.revoked_at IS NULL AND f.revoked_at IS NULL AND f.mfa_enrolled_at IS NOT NULL AND f.mfa_last_counter IS NOT NULL
        AND (p.expires_at IS NULL OR p.expires_at>clock_timestamp()) AND (f.expires_at IS NULL OR f.expires_at>clock_timestamp())
        AND NOT EXISTS (SELECT FROM faceaccess.audit_log other WHERE other.organization_id=o AND other.target_id=u
            AND other.action='op120_setup' AND other.request_id<>a.request_id AND other.metadata=a.metadata);
$$;

CREATE FUNCTION faceaccess_api.operator_password(o bigint,login text,id uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET lock_timeout='1s' AS $$
DECLARE b jsonb;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(o,id);
    SELECT faceaccess_auth_internal.operator_binding(o,v.user_id) INTO b FROM faceaccess.app_user v
        WHERE v.organization_id=o AND v.username=lower(btrim(login));
    RETURN (SELECT jsonb_build_object('binding',b,'phc',secret_hash,'deadline',extract(epoch FROM clock_timestamp())+30)
        FROM faceaccess.user_credential WHERE organization_id=o AND credential_id=(b->>'password_id')::bigint
        AND (locked_until IS NULL OR locked_until<=clock_timestamp()));
END;
$$;

CREATE FUNCTION faceaccess_api.operator_password_result(o bigint,b jsonb,id uuid,deadline numeric,ok boolean)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET lock_timeout='1s' AS $$
DECLARE u bigint:=(b->>'user')::bigint; ts timestamptz;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(o,id);
    ts:=clock_timestamp();
    IF (b=faceaccess_auth_internal.operator_binding(o,u) AND deadline>extract(epoch FROM ts)
        AND deadline<=extract(epoch FROM ts)+30) IS NOT TRUE THEN RETURN NULL; END IF;
    UPDATE faceaccess.user_credential SET failed_attempts=CASE WHEN ok THEN 0 ELSE least(failed_attempts,9)+1 END,
        locked_until=CASE WHEN NOT ok THEN faceaccess_auth_internal.activation_lock_deadline(least(failed_attempts,9)+1,ts) END
        WHERE organization_id=o AND credential_id=(b->>'password_id')::bigint AND (locked_until IS NULL OR locked_until<=ts)
        AND (NOT ok OR failed_attempts<>0 OR locked_until IS NOT NULL);
    b:=faceaccess_auth_internal.operator_binding(o,u);
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,request_id,metadata)
        VALUES(o,'SYSTEM',CASE WHEN ok THEN 'op120_proved' ELSE 'op120_password_denied' END,'app_user',u,
            CASE WHEN ok THEN 'SUCCESS' ELSE 'DENIED' END,id,
            CASE WHEN ok THEN jsonb_build_object('deadline',deadline,'binding',encode(sha256(convert_to(b::text,'UTF8')),'hex'))
                ELSE '{}'::jsonb END) ON CONFLICT DO NOTHING;
    IF FOUND AND ok THEN RETURN b; END IF;
    RETURN NULL;
END;
$$;

CREATE FUNCTION faceaccess_auth_internal.operator_proof(o bigint,b jsonb,id uuid)
RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $$
    SELECT b=faceaccess_auth_internal.operator_binding(o,(b->>'user')::bigint) AND EXISTS (
        SELECT FROM faceaccess.audit_log WHERE organization_id=o AND request_id=id AND action='op120_proved'
        AND target_id=(b->>'user')::bigint AND (metadata->>'deadline')::numeric>extract(epoch FROM clock_timestamp())
        AND metadata->>'binding'=encode(sha256(convert_to(b::text,'UTF8')),'hex'));
$$;

CREATE FUNCTION faceaccess_api.operator_factor(o bigint,b jsonb,id uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET lock_timeout='1s' AS $$
DECLARE result jsonb;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(o,id);
    IF faceaccess_auth_internal.operator_proof(o,b,id) IS NOT TRUE THEN RETURN NULL; END IF;
    SELECT jsonb_build_object('factor',mfa_factor_id,'envelope',encode(mfa_secret_encrypted,'hex'),
        'key_ref',mfa_key_ref,'time',extract(epoch FROM clock_timestamp())) INTO result
        FROM faceaccess.user_credential WHERE organization_id=o AND credential_id=(b->>'factor_id')::bigint
        AND (locked_until IS NULL OR locked_until<=clock_timestamp());
    IF result IS NULL THEN RETURN NULL; END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,request_id)
        VALUES(o,'SYSTEM','op120_claim','app_user',(b->>'user')::bigint,'SUCCESS',id) ON CONFLICT DO NOTHING;
    IF FOUND THEN RETURN result; END IF;
    RETURN NULL;
END;
$$;

CREATE FUNCTION faceaccess_api.operator_finish(o bigint,b jsonb,id uuid,counter_value bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET lock_timeout='1s' AS $$
DECLARE u bigint:=(b->>'user')::bigint; ts timestamptz; deadline timestamptz; sid bigint; tick bigint;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(o,id);
    IF faceaccess_auth_internal.operator_proof(o,b,id) IS NOT TRUE OR NOT EXISTS (
        SELECT FROM faceaccess.audit_log WHERE organization_id=o AND request_id=id AND action='op120_claim' AND target_id=u)
        THEN RETURN NULL; END IF;
    ts:=clock_timestamp();
    tick:=floor(extract(epoch FROM ts)/30);
    UPDATE faceaccess.user_credential SET mfa_last_counter=counter_value,last_used_at=ts,failed_attempts=0,locked_until=NULL
        WHERE organization_id=o AND credential_id=(b->>'factor_id')::bigint AND counter_value>mfa_last_counter
        AND counter_value BETWEEN tick-1 AND tick AND (locked_until IS NULL OR locked_until<=ts);
    IF NOT FOUND THEN
        UPDATE faceaccess.user_credential SET failed_attempts=least(failed_attempts,9)+1,
            locked_until=faceaccess_auth_internal.activation_lock_deadline(least(failed_attempts,9)+1,ts)
            WHERE organization_id=o AND credential_id=(b->>'factor_id')::bigint;
        INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,request_id)
            VALUES(o,'SYSTEM','op120_totp_denied','app_user',u,'DENIED',id);
        RETURN NULL;
    END IF;
    SELECT least(ts+interval '5 minutes',min(expires_at)) INTO deadline FROM faceaccess.user_credential
        WHERE organization_id=o AND credential_id IN ((b->>'factor_id')::bigint,(b->>'password_id')::bigint);
    b:=faceaccess_auth_internal.operator_binding(o,u);
    IF b IS NULL OR deadline<=ts+interval '1 second' THEN RAISE EXCEPTION 'Expired operator binding'; END IF;
    INSERT INTO faceaccess.auth_session(organization_id,user_id,created_at,last_seen_at,expires_at,idle_expires_at,
        authentication_method,mfa_verified_at) VALUES(o,u,ts,ts,deadline,deadline,'OPERATOR_PASSWORD_TOTP',ts)
        RETURNING session_id INTO sid;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,request_id,metadata)
        VALUES(o,'SYSTEM','op120_issued','app_user',u,'SUCCESS',id,
            jsonb_build_object('session',sid,'binding',encode(sha256(convert_to(b::text,'UTF8')),'hex')));
    RETURN faceaccess_auth_internal.admin_session_response(sid,o,u,ts,deadline);
END;
$$;

CREATE FUNCTION faceaccess_auth_internal.operator_live(o bigint,s bigint,u bigint,exp bigint)
RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on AS $$
    SELECT EXISTS (SELECT FROM faceaccess.auth_session x JOIN faceaccess.audit_log a
        ON a.organization_id=x.organization_id AND a.target_id=x.user_id AND a.action='op120_issued'
        AND a.outcome='SUCCESS' AND (a.metadata->>'session')::bigint=s
        WHERE x.organization_id=o AND x.session_id=s AND x.user_id=u
        AND x.authentication_method='OPERATOR_PASSWORD_TOTP' AND x.revoked_at IS NULL
        AND a.metadata->>'binding'=encode(sha256(convert_to(faceaccess_auth_internal.operator_binding(o,u)::text,'UTF8')),'hex')
        AND x.mfa_verified_at<=clock_timestamp() AND clock_timestamp()<least(x.expires_at,x.idle_expires_at,
            x.mfa_verified_at+interval '5 minutes') AND extract(epoch FROM clock_timestamp())<exp);
$$;

CREATE FUNCTION faceaccess_api.operator_logout(o bigint,s bigint,u bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on SET lock_timeout='1s' AS $$
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(o,gen_random_uuid());
    UPDATE faceaccess.auth_session SET revoked_at=clock_timestamp(),revocation_reason='logout'
        WHERE organization_id=o AND user_id=u AND session_id=s AND revoked_at IS NULL
        AND authentication_method='OPERATOR_PASSWORD_TOTP';
    IF NOT FOUND THEN RETURN false; END IF;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,request_id)
        VALUES(o,'SYSTEM','op120_revoked','app_user',u,'SUCCESS',gen_random_uuid());
    RETURN true;
END;
$$;

CREATE FUNCTION faceaccess_auth_internal.invalidate_operator()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on AS $$
DECLARE o bigint:=coalesce(NEW.organization_id,OLD.organization_id); u bigint; r bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(o);
    PERFORM faceaccess.set_tenant_context(o);
    IF TG_TABLE_NAME IN ('app_user','user_credential') THEN u:=OLD.user_id;
    ELSIF TG_TABLE_NAME IN ('role','role_capability') THEN r:=coalesce(OLD.role_id,NEW.role_id);
    END IF;
    WITH revoked AS (
        UPDATE faceaccess.auth_session x SET revoked_at=clock_timestamp(),revocation_reason='identity_changed'
        WHERE x.organization_id=o AND x.authentication_method='OPERATOR_PASSWORD_TOTP' AND revoked_at IS NULL
            AND (u IS NULL OR x.user_id=u) AND (r IS NULL OR EXISTS (SELECT FROM faceaccess.app_user v
                WHERE v.organization_id=o AND v.user_id=x.user_id AND v.role_id=r)) RETURNING x.user_id
    ) INSERT INTO faceaccess.audit_log(organization_id,actor_type,action,target_type,target_id,outcome,request_id)
        SELECT o,'SYSTEM','op120_revoked','app_user',user_id,'SUCCESS',gen_random_uuid() FROM revoked;
    IF TG_TABLE_NAME='app_user' THEN
        IF OLD.role_id<>NEW.role_id THEN
            -- RLS only admits the two credential IDs attested by the operator setup receipt.
            UPDATE faceaccess.user_credential SET revoked_at=clock_timestamp()
                WHERE organization_id=o AND user_id=u AND revoked_at IS NULL;
        END IF;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER operator_user AFTER UPDATE OF role_id,is_active,deleted_at ON faceaccess.app_user
    FOR EACH ROW WHEN ((OLD.role_id,OLD.is_active,OLD.deleted_at) IS DISTINCT FROM (NEW.role_id,NEW.is_active,NEW.deleted_at))
    EXECUTE FUNCTION faceaccess_auth_internal.invalidate_operator();
CREATE TRIGGER operator_tenant AFTER UPDATE OF is_active,deleted_at ON faceaccess.organization
    FOR EACH ROW EXECUTE FUNCTION faceaccess_auth_internal.invalidate_operator();
CREATE TRIGGER operator_grant AFTER INSERT OR DELETE OR UPDATE ON faceaccess.role_capability
    FOR EACH ROW EXECUTE FUNCTION faceaccess_auth_internal.invalidate_operator();
CREATE TRIGGER operator_role AFTER UPDATE OF name,is_system_role ON faceaccess.role
    FOR EACH ROW EXECUTE FUNCTION faceaccess_auth_internal.invalidate_operator();
CREATE TRIGGER operator_credential AFTER UPDATE OF revoked_at,expires_at OR DELETE ON faceaccess.user_credential
    FOR EACH ROW EXECUTE FUNCTION faceaccess_auth_internal.invalidate_operator();

CREATE FUNCTION faceaccess_api.operator_history(o bigint,s bigint,u bigint,exp bigint,
    lo timestamptz,hi timestamptz,at_time timestamptz,after_id bigint,point bigint,decision text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET row_security=on
    SET timezone='UTC' SET lock_timeout='1s' AS $$
DECLARE req uuid:=gen_random_uuid(); result_page jsonb;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(o,req);
    IF (isfinite(lo) AND isfinite(hi) AND hi>lo AND hi-lo<=interval '24 hours'
        AND (at_time IS NULL AND after_id IS NULL OR at_time>=lo AND at_time<hi AND after_id>0)
        AND (point IS NULL OR point>0) AND (decision IS NULL OR decision IN ('GRANTED','DENIED'))
        AND faceaccess_auth_internal.operator_live(o,s,u,exp)) IS NOT TRUE THEN RETURN NULL; END IF;
    WITH page AS MATERIALIZED (
        SELECT access_log_id,occurred_at,access_point_id,authentication_method,result FROM faceaccess.access_log
        WHERE organization_id=o AND occurred_at>=lo AND occurred_at<hi
        AND (occurred_at,access_log_id)<(coalesce(at_time,hi),coalesce(after_id,0))
        AND (point IS NULL OR access_point_id=point) AND (decision IS NULL OR result=decision)
        ORDER BY occurred_at DESC,access_log_id DESC LIMIT 51
    ), visible AS MATERIALIZED (SELECT * FROM page ORDER BY occurred_at DESC,access_log_id DESC LIMIT 50)
    SELECT jsonb_build_object('items',coalesce((SELECT jsonb_agg(to_jsonb(v)-'access_log_id'
        ORDER BY occurred_at DESC,access_log_id DESC) FROM visible v),'[]'::jsonb),
        'next_cursor',CASE WHEN (SELECT count(*) FROM page)>50 THEN (SELECT jsonb_build_object(
            'occurred_at',occurred_at,'record_id',access_log_id) FROM visible ORDER BY occurred_at,access_log_id LIMIT 1) END)
        INTO result_page;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,outcome,request_id)
        VALUES(o,'USER',u,'op120_read','access_log','SUCCESS',req);
    IF NOT faceaccess_auth_internal.operator_live(o,s,u,exp) THEN RAISE EXCEPTION 'Operator session expired'; END IF;
    RETURN result_page;
END;
$$;

REVOKE ALL ON FUNCTION faceaccess_auth_internal.operator_binding(bigint,bigint),
    faceaccess_auth_internal.operator_proof(bigint,jsonb,uuid),
    faceaccess_auth_internal.operator_live(bigint,bigint,bigint,bigint),
    faceaccess_auth_internal.invalidate_operator() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.operator_binding(bigint,bigint)
    TO faceaccess_login_password_owner,faceaccess_login_mfa_owner,faceaccess_login_session_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.operator_proof(bigint,jsonb,uuid) TO faceaccess_login_mfa_owner;
GRANT EXECUTE ON FUNCTION faceaccess_auth_internal.operator_live(bigint,bigint,bigint,bigint) TO faceaccess_history_reader_owner;
GRANT CREATE ON SCHEMA faceaccess_auth_internal TO faceaccess_login_session_owner;
ALTER FUNCTION faceaccess_auth_internal.operator_live(bigint,bigint,bigint,bigint) OWNER TO faceaccess_login_session_owner;
ALTER FUNCTION faceaccess_auth_internal.invalidate_operator() OWNER TO faceaccess_login_session_owner;
REVOKE CREATE ON SCHEMA faceaccess_auth_internal FROM faceaccess_login_session_owner;

DO $grant$
DECLARE pair text[]; f text; workload text;
BEGIN
    FOREACH pair SLICE 1 IN ARRAY ARRAY[
        ['operator_password(bigint,text,uuid)','login_password'],
        ['operator_password_result(bigint,jsonb,uuid,numeric,boolean)','login_password'],
        ['operator_factor(bigint,jsonb,uuid)','login_mfa'],
        ['operator_finish(bigint,jsonb,uuid,bigint)','login_mfa'],
        ['operator_logout(bigint,bigint,bigint)','login_session'],
        ['operator_history(bigint,bigint,bigint,bigint,timestamptz,timestamptz,timestamptz,bigint,bigint,text)','history_reader']
    ] LOOP
        f:='faceaccess_api.'||pair[1];
        workload:='faceaccess_'||pair[2];
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',f);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',f,workload);
        EXECUTE format('GRANT CREATE ON SCHEMA faceaccess_api TO %I',workload||'_owner');
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I',f,workload||'_owner');
        EXECUTE format('REVOKE CREATE ON SCHEMA faceaccess_api FROM %I',workload||'_owner');
    END LOOP;
END;
$grant$;
