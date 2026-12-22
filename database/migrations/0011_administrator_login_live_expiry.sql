-- Recheck credential expiry with the current clock and snapshot after the tenant lock.
CREATE OR REPLACE FUNCTION faceaccess_auth_internal.admin_login_binding(p_org bigint,p_user bigint)
RETURNS jsonb LANGUAGE sql VOLATILE SET search_path = pg_catalog, pg_temp AS $body$
    SELECT jsonb_build_object('org',o.organization_id,'user',u.user_id,'role',r.role_id,
        'org_rev',o.xmin::text,'user_rev',u.xmin::text,'role_rev',r.xmin::text,
        'password_id',p.credential_id,'password_rev',p.xmin::text,
        'factor_id',f.credential_id,'factor_rev',f.xmin::text,
        'profile',issued.metadata->>'password_input_profile','capabilities',(
            SELECT jsonb_agg(jsonb_build_array(rc.capability_code,rc.xmin::text) ORDER BY rc.capability_code)
            FROM faceaccess.role_capability rc WHERE rc.organization_id=p_org AND rc.role_id=r.role_id
        ))
    FROM faceaccess.organization o
    JOIN faceaccess.app_user u USING (organization_id)
    JOIN faceaccess.role r ON r.organization_id=u.organization_id AND r.role_id=u.role_id
    JOIN faceaccess.audit_log activated ON activated.organization_id=u.organization_id
        AND activated.target_type='app_user' AND activated.target_id=u.user_id
        AND activated.action='initial_admin_activated' AND activated.outcome='SUCCESS'
    JOIN faceaccess.audit_log issued ON issued.organization_id=activated.organization_id
        AND issued.request_id=activated.request_id AND issued.target_id=u.user_id
        AND issued.action='initial_admin_activation_issued' AND issued.outcome='SUCCESS'
    JOIN faceaccess.user_credential p ON p.organization_id=u.organization_id AND p.user_id=u.user_id
        AND p.credential_id=(activated.metadata->>'password_credential_id')::bigint AND p.credential_type='PASSWORD'
    JOIN faceaccess.user_credential f ON f.organization_id=u.organization_id AND f.user_id=u.user_id
        AND f.credential_id=(activated.metadata->>'factor_credential_id')::bigint AND f.credential_type='TOTP'
    WHERE o.organization_id=p_org AND u.user_id=p_user AND o.is_active AND o.deleted_at IS NULL
        AND u.is_active AND u.deleted_at IS NULL AND r.is_system_role AND r.name='Administrator'
        AND EXISTS (SELECT FROM faceaccess.role_capability rc WHERE rc.organization_id=p_org
            AND rc.role_id=r.role_id AND rc.capability_code='manage_users')
        AND p.revoked_at IS NULL AND (p.expires_at IS NULL OR p.expires_at>clock_timestamp())
        AND f.revoked_at IS NULL AND (f.expires_at IS NULL OR f.expires_at>clock_timestamp())
        AND f.mfa_enrolled_at IS NOT NULL AND f.mfa_last_counter IS NOT NULL
        AND issued.metadata->>'password_input_profile' IN ('UTF8_NFC_V1','UTF8_EXACT_V1');
$body$;
