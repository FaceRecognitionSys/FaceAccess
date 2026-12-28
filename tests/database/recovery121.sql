-- Only loaded by the disposable 121 harness. No changes to deployment roles.
CREATE ROLE isolated121_owner NOLOGIN NOBYPASSRLS;
GRANT USAGE ON SCHEMA isolated121, faceaccess, faceaccess_api TO isolated121_owner;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(),faceaccess.set_tenant_context(bigint),
    faceaccess_api.prepare_notification(bigint,bigint,uuid,text,text,integer),
    faceaccess_api.notification_destination(bigint,bigint,text) TO isolated121_owner;
CREATE TABLE isolated121.ticket(
    org bigint REFERENCES isolated121.lifecycle(org), revision bigint NOT NULL,
    purpose text NOT NULL, request uuid NOT NULL, expires timestamptz NOT NULL,
    used boolean NOT NULL DEFAULT false, PRIMARY KEY(org,request));
ALTER TABLE isolated121.ticket ENABLE ROW LEVEL SECURITY;
ALTER TABLE isolated121.ticket FORCE ROW LEVEL SECURITY;
GRANT SELECT,UPDATE(used),INSERT ON isolated121.ticket TO isolated121_owner;
GRANT SELECT ON isolated121.lifecycle TO isolated121_owner;
GRANT SELECT,INSERT ON isolated121.queue TO isolated121_owner;
GRANT SELECT,INSERT,UPDATE(exited,outcome) ON isolated121.admission TO isolated121_owner;
DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['lifecycle','queue','ticket','admission'] LOOP
        EXECUTE format('CREATE POLICY scoped ON isolated121.%I TO isolated121_owner USING
          (org=faceaccess.current_tenant_id()) WITH CHECK(org=faceaccess.current_tenant_id())',t);
    END LOOP;
END $$;

CREATE FUNCTION isolated121.issue(o bigint,r bigint,k text,q uuid,until_at timestamptz)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(o);
    PERFORM faceaccess.set_tenant_context(o);
    INSERT INTO isolated121.ticket(org,revision,purpose,request,expires)
    SELECT o,r,k,q,until_at FROM isolated121.lifecycle
    WHERE org=o AND phase='ACTIVE' AND revision=r AND until_at>clock_timestamp()
    ON CONFLICT DO NOTHING;
    RETURN FOUND;
END $$;

CREATE FUNCTION isolated121.consume(o bigint,r bigint,k text,q uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(o);
    PERFORM faceaccess.set_tenant_context(o);
    UPDATE isolated121.ticket t SET used=true FROM isolated121.lifecycle l
    WHERE t.org=o AND l.org=o AND l.phase='ACTIVE' AND l.revision=r AND t.revision=r
      AND t.request=q AND t.purpose=k AND NOT t.used AND t.expires>clock_timestamp();
    RETURN FOUND;
END $$;

-- Run the ordinary final live job check in the SAME transaction as admission.
-- An exception rejects the entire preparation, including HANDOFF_STARTED.
CREATE FUNCTION isolated121.handoff(o bigint,r bigint,q uuid,n bigint,c uuid,i uuid,a uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE j jsonb;
BEGIN
    j:=faceaccess_api.prepare_notification(o,n,c,'fixture-email','fixture-wa',24);
    IF j IS NULL THEN RETURN false; END IF;
    IF NOT isolated121.consume(o,r,'job:'||n||':'||c,q) THEN
        RAISE EXCEPTION 'Stale handoff' USING ERRCODE='42501';
    END IF;
    INSERT INTO isolated121.queue VALUES(o,r,q,a,true,true,true,clock_timestamp()+interval '1 minute',false);
    INSERT INTO isolated121.admission(org,revision,job,attempt,incarnation,correlation)
        VALUES(o,r,q,c,i,a);
    RETURN true;
END $$;

CREATE FUNCTION isolated121.challenge(o bigint,r bigint,q uuid,u bigint,ch text,i uuid,a uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE dst jsonb;
BEGIN
    dst:=faceaccess_api.notification_destination(o,u,ch);
    IF dst IS NULL OR NOT isolated121.consume(o,r,'verify:'||u||':'||ch||':'||
        encode(sha256(decode(dst->>'envelope','base64')),'hex'),q) THEN RETURN false; END IF;
    INSERT INTO isolated121.queue VALUES(o,r,q,a,true,true,true,clock_timestamp()+interval '1 minute',false);
    INSERT INTO isolated121.admission(org,revision,job,attempt,incarnation,correlation)
        VALUES(o,r,q,q,i,a);
    RETURN true;
END $$;

CREATE FUNCTION isolated121.exited(o bigint,i uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(o);
    PERFORM faceaccess.set_tenant_context(o);
    UPDATE isolated121.admission SET exited=true,outcome='UNKNOWN'
        WHERE org=o AND incarnation=i AND NOT exited;
    RETURN FOUND;
END $$;

CREATE FUNCTION isolated121.receipt(o bigint,q uuid,c uuid,a uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(o);
    PERFORM faceaccess.set_tenant_context(o);
    UPDATE isolated121.admission SET outcome='ACCEPTED'
        WHERE org=o AND job=q AND attempt=c AND correlation=a AND exited AND outcome='UNKNOWN';
    RETURN FOUND;
END $$;
DO $$
DECLARE fn regprocedure; audience text;
BEGIN
    FOR fn,audience IN SELECT p.oid::regprocedure,CASE p.proname WHEN 'issue' THEN 'issuer'
        WHEN 'handoff' THEN 'gateway' WHEN 'consume' THEN 'gateway' WHEN 'challenge' THEN 'gateway'
        WHEN 'exited' THEN 'supervisor' WHEN 'receipt' THEN 'receipt' END
        FROM pg_proc p WHERE pronamespace='isolated121'::regnamespace LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',fn);
        EXECUTE format('GRANT USAGE ON SCHEMA isolated121 TO isolated121_%s',audience);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO isolated121_%s',fn,audience);
        EXECUTE format('ALTER FUNCTION %s OWNER TO isolated121_owner',fn);
    END LOOP;
END $$;
