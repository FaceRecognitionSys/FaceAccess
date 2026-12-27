-- Tenant profile only. No lifecycle operation or platform authority.
GRANT SELECT (name,address,slug,updated_at), UPDATE (name,address,updated_at)
    ON faceaccess.organization TO faceaccess_facility_admin_owner;
CREATE POLICY profile_edit ON faceaccess.organization FOR UPDATE TO faceaccess_facility_admin_owner
    USING (is_active AND deleted_at IS NULL) WITH CHECK (is_active AND deleted_at IS NULL);
CREATE POLICY profile_receipt ON faceaccess.audit_log FOR INSERT TO faceaccess_facility_admin_owner
    WITH CHECK (action IN ('profile121_read','profile121_update') AND outcome='SUCCESS'
        AND actor_type='USER' AND actor_user_id IS NOT NULL AND target_type='organization'
        AND target_id=organization_id AND request_id IS NOT NULL AND metadata='{}' AND ip_address IS NULL);
CREATE POLICY profile_reserve ON faceaccess.audit_log AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (NOT starts_with(action,'profile121_') OR current_user='faceaccess_facility_admin_owner');
CREATE POLICY profile_immutable ON faceaccess.audit_log AS RESTRICTIVE FOR UPDATE TO PUBLIC
    USING (NOT starts_with(action,'profile121_')) WITH CHECK (NOT starts_with(action,'profile121_'));
CREATE POLICY profile_keep ON faceaccess.audit_log AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING (NOT starts_with(action,'profile121_'));
CREATE UNIQUE INDEX profile121_request ON faceaccess.audit_log(organization_id,request_id)
    WHERE starts_with(action,'profile121_');

CREATE FUNCTION faceaccess_api.organization_profile(o bigint,s bigint,u bigint,exp bigint,
    req uuid,revision timestamptz,label text,addr text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp
    SET row_security=on SET lock_timeout='1s' AS $$
DECLARE rid uuid:=coalesce(req,gen_random_uuid()); result jsonb; verified timestamptz;
BEGIN
    PERFORM faceaccess_auth_internal.enter_activation(o,rid);
    SELECT verified_at INTO verified FROM faceaccess_auth_internal.role_admin_live(o,s,u,exp);
    IF NOT FOUND OR clock_timestamp()>=verified+interval '300 seconds' THEN RETURN NULL; END IF;
    IF req IS NOT NULL THEN
        IF (length(label) BETWEEN 1 AND 100 AND length(addr) BETWEEN 1 AND 255
            AND label=btrim(label) AND addr=btrim(addr) AND label !~ '[[:cntrl:]]'
            AND addr !~ '[[:cntrl:]]' AND req<>'00000000-0000-0000-0000-000000000000') IS NOT TRUE THEN RETURN NULL; END IF;
        UPDATE faceaccess.organization SET name=label,address=addr,
            updated_at=greatest(clock_timestamp(),updated_at+interval '1 microsecond')
            WHERE organization_id=o AND updated_at=revision;
        IF NOT FOUND THEN RETURN NULL; END IF;
    ELSIF num_nonnulls(revision,label,addr)>0 THEN RETURN NULL;
    END IF;
    SELECT jsonb_build_object('name',name,'address',address,'slug',slug,'updated_at',updated_at)
        INTO STRICT result FROM faceaccess.organization WHERE organization_id=o;
    INSERT INTO faceaccess.audit_log(organization_id,actor_type,actor_user_id,action,target_type,target_id,outcome,request_id)
        VALUES(o,'USER',u,CASE WHEN req IS NULL THEN 'profile121_read' ELSE 'profile121_update' END,
               'organization',o,'SUCCESS',rid);
    IF clock_timestamp()>=least(verified+interval '300 seconds',to_timestamp(exp)) THEN
        RAISE EXCEPTION 'Profile session expired';
    END IF;
    RETURN result;
END;
$$;
REVOKE ALL ON FUNCTION faceaccess_api.organization_profile FROM PUBLIC;
GRANT EXECUTE ON FUNCTION faceaccess_api.organization_profile TO faceaccess_facility_admin;
GRANT CREATE ON SCHEMA faceaccess_api TO faceaccess_facility_admin_owner;
ALTER FUNCTION faceaccess_api.organization_profile OWNER TO faceaccess_facility_admin_owner;
REVOKE CREATE ON SCHEMA faceaccess_api FROM faceaccess_facility_admin_owner;
