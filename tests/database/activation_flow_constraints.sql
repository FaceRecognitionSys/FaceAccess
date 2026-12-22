\set ON_ERROR_STOP on
BEGIN;
DO $guard$
BEGIN
    IF current_database() <> 'faceaccess_role_test'
       OR current_setting('server_version_num') <> '170012'
       OR current_setting('data_directory') NOT LIKE '%faceaccess-pg-test-%' THEN
        RAISE EXCEPTION 'A03 requires the disposable PostgreSQL 17.12 harness';
    END IF;
END;
$guard$;
\ir _expect_rejection.sql

DO $catalog$
DECLARE
    flow_table regclass := 'faceaccess_auth_internal.initial_admin_activation_flow'::regclass;
BEGIN
    IF EXISTS (
        WITH expected(column_name, data_type, required, default_value) AS (VALUES
            ('organization_id', 'bigint', true, NULL),
            ('flow_id', 'uuid', true, NULL),
            ('user_id', 'bigint', true, NULL),
            ('role_id', 'bigint', true, NULL),
            ('provisioning_audit_id', 'bigint', true, NULL),
            ('password_enrollment_audit_id', 'bigint', true, NULL),
            ('password_credential_id', 'bigint', true, NULL),
            ('binding_mode', 'character varying(10)', true, NULL),
            ('password_input_profile', 'character varying(16)', true, NULL),
            ('legacy_provenance_ref', 'uuid', false, NULL),
            ('identity_evidence_ref', 'uuid', true, NULL),
            ('proofing_operator_ref', 'uuid', true, NULL),
            ('approving_operator_ref', 'uuid', true, NULL),
            ('state', 'character varying(24)', true, '''CHALLENGE_PENDING''::character varying'),
            ('version', 'bigint', true, '0'),
            ('challenge_digest', 'bytea', false, NULL),
            ('handle_digest', 'bytea', false, NULL),
            ('factor_credential_id', 'bigint', false, NULL),
            ('created_at', 'timestamp with time zone', true, NULL),
            ('expires_at', 'timestamp with time zone', true, NULL),
            ('identity_verified_at', 'timestamp with time zone', false, NULL),
            ('password_verified_at', 'timestamp with time zone', false, NULL),
            ('password_valid_until', 'timestamp with time zone', false, NULL),
            ('challenge_attempts', 'integer', true, '0'),
            ('password_attempts', 'integer', true, '0'),
            ('totp_attempts', 'integer', true, '0'),
            ('claim_id', 'uuid', false, NULL),
            ('claim_kind', 'character varying(16)', false, NULL),
            ('claim_expires_at', 'timestamp with time zone', false, NULL),
            ('closed_at', 'timestamp with time zone', false, NULL),
            ('close_reason', 'character varying(24)', false, NULL)
        ), actual AS (
            SELECT a.attname::text, format_type(a.atttypid, a.atttypmod), a.attnotnull,
                pg_get_expr(d.adbin, d.adrelid)
            FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
            WHERE a.attrelid = flow_table AND a.attnum > 0 AND NOT a.attisdropped
        )
        SELECT * FROM expected EXCEPT SELECT * FROM actual
    ) OR (SELECT count(*) FROM pg_attribute
          WHERE attrelid = flow_table AND attnum > 0 AND NOT attisdropped) <> 31 THEN
        RAISE EXCEPTION 'Unexpected activation flow columns, nullability or defaults';
    END IF;

    IF (SELECT count(*) FROM pg_constraint WHERE conrelid = flow_table AND contype = 'f'
        AND convalidated AND confdeltype = 'r' AND confupdtype = 'a' AND confmatchtype = 's') <> 7
       OR (SELECT count(*) FROM pg_constraint WHERE conrelid = flow_table AND contype IN ('p','u')
           AND pg_get_constraintdef(oid) IN ('PRIMARY KEY (organization_id, flow_id)', 'UNIQUE (flow_id)')) <> 2
       OR NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid = flow_table) THEN
        RAISE EXCEPTION 'Unexpected activation keys or RLS flags';
    END IF;

    IF EXISTS (
        WITH expected(index_name, columns) AS (VALUES
            ('activation_one_open_flow_idx', 'organization_id, user_id'),
            ('activation_user_created_idx', 'organization_id, user_id, created_at'),
            ('activation_user_expires_idx', 'organization_id, user_id, expires_at'),
            ('activation_state_expires_idx', 'organization_id, state, expires_at'),
            ('activation_role_idx', 'organization_id, role_id'),
            ('activation_prov_audit_idx', 'organization_id, provisioning_audit_id'),
            ('activation_enroll_audit_idx', 'organization_id, password_enrollment_audit_id'),
            ('activation_password_idx', 'organization_id, user_id, password_credential_id'),
            ('activation_factor_idx', 'organization_id, user_id, factor_credential_id')
        )
        SELECT FROM expected e WHERE NOT EXISTS (
            SELECT FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
            WHERE i.indrelid = flow_table AND i.indisvalid AND c.relname = e.index_name
            AND (SELECT string_agg(pg_get_indexdef(i.indexrelid, k, false), ', ' ORDER BY k)
                 FROM generate_series(1, i.indnkeyatts::integer) AS g(k)) = e.columns
            AND CASE WHEN c.relname = 'activation_one_open_flow_idx'
                THEN i.indisunique AND pg_get_expr(i.indpred, i.indrelid) = '(closed_at IS NULL)'
                ELSE NOT i.indisunique AND i.indpred IS NULL END
        )
    ) THEN RAISE EXCEPTION 'Unexpected activation index contract'; END IF;
END;
$catalog$;

-- Fixed synthetic identities keep FK failure attribution and RLS assertions deterministic.
INSERT INTO faceaccess.organization (organization_id, name, slug, address, updated_at)
    OVERRIDING SYSTEM VALUE VALUES
    (91001, 'Flow fixture A', 'flow-fixture-a', 'Synthetic', now()),
    (91002, 'Flow fixture B', 'flow-fixture-b', 'Synthetic', now());
INSERT INTO faceaccess.role (organization_id, role_id, name)
    OVERRIDING SYSTEM VALUE VALUES (91001, 92001, 'Administrator'), (91002, 92002, 'Administrator');
INSERT INTO faceaccess.app_user (organization_id, user_id, role_id, first_name, last_name, username, updated_at)
    OVERRIDING SYSTEM VALUE VALUES
    (91001, 93001, 92001, 'Synthetic', 'Admin', 'admin', now()),
    (91001, 93002, 92001, 'Synthetic', 'Peer', 'peer', now()),
    (91002, 93003, 92002, 'Synthetic', 'Admin', 'admin', now());
INSERT INTO faceaccess.audit_log (organization_id, audit_log_id, actor_type, action, target_type, outcome)
    OVERRIDING SYSTEM VALUE VALUES
    (91001, 94001, 'SYSTEM', 'fixture', 'organization', 'SUCCESS'),
    (91001, 94002, 'SYSTEM', 'fixture', 'app_user', 'SUCCESS'),
    (91002, 94003, 'SYSTEM', 'fixture', 'organization', 'SUCCESS'),
    (91002, 94004, 'SYSTEM', 'fixture', 'app_user', 'SUCCESS');
INSERT INTO faceaccess.user_credential (organization_id, user_id, credential_id, credential_type, secret_hash)
    OVERRIDING SYSTEM VALUE VALUES
    (91001, 93001, 95001, 'PASSWORD', 'synthetic-fixture'),
    (91001, 93002, 95002, 'PASSWORD', 'synthetic-fixture'),
    (91002, 93003, 95003, 'PASSWORD', 'synthetic-fixture');
INSERT INTO faceaccess.user_credential
    (organization_id, user_id, credential_id, credential_type, mfa_factor_id, mfa_secret_encrypted, mfa_key_ref, expires_at)
    OVERRIDING SYSTEM VALUE
    SELECT organization_id, user_id, credential_id, 'TOTP', gen_random_uuid(),
        decode('010100000001' || repeat('00', 49), 'hex'), 'synthetic-reference', now() + interval '1 day'
    FROM (VALUES (91001, 93001, 95004), (91001, 93002, 95005), (91002, 93003, 95006))
         AS subjects(organization_id, user_id, credential_id);

CREATE FUNCTION pg_temp.insert_flow(p_row faceaccess_auth_internal.initial_admin_activation_flow)
RETURNS void LANGUAGE sql AS $test$
    INSERT INTO faceaccess_auth_internal.initial_admin_activation_flow SELECT (p_row).*;
$test$;

-- All malformed-row cases must fail at a CHECK or a NOT NULL constraint.
CREATE FUNCTION pg_temp.reject_flow_shape(p_row faceaccess_auth_internal.initial_admin_activation_flow,
    expected_state text DEFAULT '23514')
RETURNS void LANGUAGE plpgsql AS $test$
BEGIN
    PERFORM pg_temp.insert_flow(p_row);
    RAISE EXCEPTION 'Malformed flow was accepted';
EXCEPTION WHEN OTHERS THEN
    IF SQLSTATE <> expected_state THEN RAISE; END IF;
END;
$test$;

DO $cases$
DECLARE
    base faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    pending faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    verified faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    totp faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    other_tenant faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    variant faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
    test_case record;
    fk_name text;
    flow_table regclass := 'faceaccess_auth_internal.initial_admin_activation_flow'::regclass;
    flow_id_a constant uuid := gen_random_uuid();
    flow_id_b constant uuid := gen_random_uuid();
BEGIN
    base.organization_id := 91001;
    base.flow_id := flow_id_a;
    base.user_id := 93001;
    base.role_id := 92001;
    base.provisioning_audit_id := 94001;
    base.password_enrollment_audit_id := 94002;
    base.password_credential_id := 95001;
    base.binding_mode := 'RECEIPT';
    base.password_input_profile := 'UTF8_NFC_V1';
    base.identity_evidence_ref := gen_random_uuid();
    base.proofing_operator_ref := gen_random_uuid();
    base.approving_operator_ref := gen_random_uuid();
    base.state := 'CHALLENGE_PENDING';
    base.version := 0;
    base.challenge_digest := decode(repeat('01',32),'hex');
    -- Deliberately expired: the unique open-flow index still applies.
    base.created_at := now() - interval '20 minutes';
    base.expires_at := now() - interval '10 minutes';
    base.challenge_attempts := 0;
    base.password_attempts := 0;
    base.totp_attempts := 0;

    pending := base;
    pending.state := 'PASSWORD_PENDING';
    pending.challenge_digest := NULL;
    pending.handle_digest := decode(repeat('02',32),'hex');
    pending.identity_verified_at := base.created_at + interval '1 minute';

    verified := pending;
    verified.state := 'PASSWORD_VERIFIED';
    verified.password_verified_at := base.created_at + interval '2 minutes';
    verified.password_valid_until := base.created_at + interval '7 minutes';

    totp := verified;
    totp.state := 'TOTP_PENDING';
    totp.factor_credential_id := 95004;

    FOR test_case IN SELECT * FROM (VALUES
        ('{"identity_evidence_ref":null}', '23502'),
        ('{"proofing_operator_ref":null}', '23502'),
        ('{"approving_operator_ref":null}', '23502'),
        ('{"binding_mode":"UNKNOWN"}', '23514'),
        ('{"binding_mode":"LEGACY"}', '23514'),
        ('{"password_input_profile":"UNKNOWN"}', '23514'),
        ('{"password_input_profile":"UTF8_EXACT_V1"}', '23514'),
        (jsonb_build_object('legacy_provenance_ref', gen_random_uuid())::text, '23514'),
        (jsonb_build_object('approving_operator_ref', base.proofing_operator_ref)::text, '23514'),
        ('{"state":"UNKNOWN"}', '23514'),
        ('{"state":"PASSWORD_PENDING"}', '23514'),
        ('{"state":"PASSWORD_VERIFIED"}', '23514'),
        ('{"state":"TOTP_PENDING"}', '23514'),
        ('{"state":"ACTIVATED"}', '23514'),
        ('{"state":"CANCELLED"}', '23514'),
        ('{"state":"EXPIRED"}', '23514'),
        ('{"challenge_digest":null}', '23514'),
        (jsonb_build_object('challenge_digest','\x'||repeat('01',31))::text, '23514'),
        (jsonb_build_object('challenge_digest','\x'||repeat('01',33))::text, '23514'),
        (jsonb_build_object('identity_verified_at',base.created_at)::text, '23514'),
        (jsonb_build_object('claim_id',gen_random_uuid())::text, '23514'),
        (jsonb_build_object('expires_at',base.created_at)::text, '23514'),
        ('{"version":-1}', '23514'),
        ('{"challenge_attempts":6}', '23514'),
        ('{"password_attempts":-1}', '23514'),
        ('{"totp_attempts":6}', '23514')
    ) AS cases(delta, expected_state) LOOP
        PERFORM pg_temp.reject_flow_shape(jsonb_populate_record(base,test_case.delta::jsonb), test_case.expected_state);
    END LOOP;

    FOR test_case IN SELECT * FROM (VALUES
        ('{"identity_verified_at":null}'),
        (jsonb_build_object('identity_verified_at',base.expires_at)::text),
        ('{"handle_digest":null}'),
        (jsonb_build_object('handle_digest','\x'||repeat('01',31))::text),
        (jsonb_build_object('claim_kind','PASSWORD','claim_expires_at',base.expires_at)::text),
        (jsonb_build_object('claim_id',gen_random_uuid(),'claim_kind','UNKNOWN','claim_expires_at',base.expires_at)::text),
        (jsonb_build_object('claim_id',gen_random_uuid(),'claim_kind','TOTP_SETUP','claim_expires_at',base.expires_at)::text),
        (jsonb_build_object('claim_id',gen_random_uuid(),'claim_kind','PASSWORD','claim_expires_at',base.created_at)::text),
        (jsonb_build_object('claim_id',gen_random_uuid(),'claim_kind','PASSWORD','claim_expires_at',base.expires_at + interval '1 second')::text)
    ) AS cases(delta) LOOP
        PERFORM pg_temp.reject_flow_shape(jsonb_populate_record(pending,test_case.delta::jsonb));
    END LOOP;

    FOR test_case IN SELECT * FROM (VALUES
        ('{"password_verified_at":null}'),
        ('{"password_valid_until":null}'),
        (jsonb_build_object('password_verified_at',base.created_at)::text),
        (jsonb_build_object('password_valid_until',verified.password_verified_at)::text),
        (jsonb_build_object('password_valid_until',base.expires_at + interval '1 second')::text),
        ('{"factor_credential_id":95004}'),
        (jsonb_build_object('claim_id',gen_random_uuid(),'claim_kind','TOTP_SETUP',
            'claim_expires_at',verified.password_valid_until + interval '1 second')::text)
    ) AS cases(delta) LOOP
        PERFORM pg_temp.reject_flow_shape(jsonb_populate_record(verified,test_case.delta::jsonb));
    END LOOP;

    FOR test_case IN SELECT * FROM (VALUES
        ('{"factor_credential_id":null}'),
        ('{"factor_credential_id":95001}'),
        ('{"password_verified_at":null,"password_valid_until":null}'),
        (jsonb_build_object('claim_id',gen_random_uuid(),'claim_kind','TOTP_VERIFY',
            'claim_expires_at',verified.password_valid_until + interval '1 second')::text)
    ) AS cases(delta) LOOP
        PERFORM pg_temp.reject_flow_shape(jsonb_populate_record(totp,test_case.delta::jsonb));
    END LOOP;

    variant := totp;
    variant.state := 'ACTIVATED';
    variant.handle_digest := NULL;
    variant.close_reason := 'ACTIVATED';
    PERFORM pg_temp.reject_flow_shape(variant);
    variant.closed_at := verified.password_valid_until;
    PERFORM pg_temp.reject_flow_shape(variant);
    variant.closed_at := verified.password_verified_at;
    variant.close_reason := 'OPERATOR_CANCEL';
    PERFORM pg_temp.reject_flow_shape(variant);
    variant.state := 'EXPIRED';
    PERFORM pg_temp.reject_flow_shape(variant);
    variant.state := 'CANCELLED';
    variant.close_reason := 'DEADLINE';
    PERFORM pg_temp.reject_flow_shape(variant);
    variant.close_reason := 'OPERATOR_CANCEL';
    variant.closed_at := base.created_at - interval '1 second';
    PERFORM pg_temp.reject_flow_shape(variant);
    variant.closed_at := verified.password_verified_at;
    variant.handle_digest := totp.handle_digest;
    PERFORM pg_temp.reject_flow_shape(variant);

    -- Check the exact local/referenced key columns and exercise every cross-tenant FK.
    FOR test_case IN SELECT * FROM (VALUES
        ('organization_id', 'organization', 'organization_id', '{"organization_id":91999}', false),
        ('organization_id,user_id', 'app_user', 'organization_id,user_id', '{"user_id":93003}', false),
        ('organization_id,role_id', 'role', 'organization_id,role_id', '{"role_id":92002}', false),
        ('organization_id,provisioning_audit_id', 'audit_log', 'organization_id,audit_log_id', '{"provisioning_audit_id":94003}', false),
        ('organization_id,password_enrollment_audit_id', 'audit_log', 'organization_id,audit_log_id', '{"password_enrollment_audit_id":94004}', false),
        ('organization_id,user_id,password_credential_id','user_credential','organization_id,user_id,credential_id','{"password_credential_id":95003}',false),
        ('organization_id,user_id,password_credential_id','user_credential','organization_id,user_id,credential_id','{"password_credential_id":95002}',false),
        ('organization_id,user_id,factor_credential_id','user_credential','organization_id,user_id,credential_id','{"factor_credential_id":95006}',true),
        ('organization_id,user_id,factor_credential_id','user_credential','organization_id,user_id,credential_id','{"factor_credential_id":95005}',true)
    ) AS cases(local_cols, parent_table, parent_cols, delta, factor_case) LOOP
        SELECT c.conname INTO STRICT fk_name FROM pg_constraint c
        WHERE c.conrelid = flow_table AND c.contype = 'f'
          AND c.confrelid = format('faceaccess.%I',test_case.parent_table)::regclass
          AND (SELECT string_agg(a.attname::text, ',' ORDER BY k.ordinality)
               FROM unnest(c.conkey) WITH ORDINALITY k(attnum,ordinality)
               JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum) = test_case.local_cols
          AND (SELECT string_agg(a.attname::text, ',' ORDER BY k.ordinality)
               FROM unnest(c.confkey) WITH ORDINALITY k(attnum,ordinality)
               JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.attnum) = test_case.parent_cols;
        variant := CASE WHEN test_case.factor_case THEN totp ELSE base END;
        variant := jsonb_populate_record(variant,test_case.delta::jsonb);
        -- Other composite FKs also fail when the tenant itself is absent.
        IF test_case.local_cols = 'organization_id' THEN
            BEGIN
                PERFORM pg_temp.insert_flow(variant);
                RAISE EXCEPTION 'Unknown organization was accepted';
            EXCEPTION WHEN foreign_key_violation THEN NULL;
            END;
            CONTINUE;
        END IF;
        PERFORM pg_temp.expect_rejection(format('SELECT pg_temp.insert_flow(%L::faceaccess_auth_internal.initial_admin_activation_flow)',variant),
            '23503',fk_name);
    END LOOP;

    PERFORM pg_temp.insert_flow(base);
    variant := base;
    variant.flow_id := gen_random_uuid();
    PERFORM pg_temp.expect_rejection(format('SELECT pg_temp.insert_flow(%L::faceaccess_auth_internal.initial_admin_activation_flow)',variant),
        '23505','activation_one_open_flow_idx');

    other_tenant := base;
    other_tenant.organization_id := 91002;
    other_tenant.user_id := 93003;
    other_tenant.role_id := 92002;
    other_tenant.provisioning_audit_id := 94003;
    other_tenant.password_enrollment_audit_id := 94004;
    other_tenant.password_credential_id := 95003;
    PERFORM pg_temp.expect_rejection(format('SELECT pg_temp.insert_flow(%L::faceaccess_auth_internal.initial_admin_activation_flow)',other_tenant),
        '23505','initial_admin_activation_flow_flow_id_key');
    other_tenant.flow_id := flow_id_b;
    PERFORM pg_temp.insert_flow(other_tenant);

    -- Structural old/new checks independent of the API proof workflow (A05 onwards).
    FOR test_case IN SELECT * FROM (VALUES
        ('version = version'), ('version = version + 2'),
        ('version = version + 1, role_id = 92002'),
        ('version = version + 1, organization_id = 91002'),
        ('version = version + 1, user_id = 93002'),
        ('version = version + 1, flow_id = gen_random_uuid()'),
        ('version = version + 1, provisioning_audit_id = 94002'),
        ('version = version + 1, password_enrollment_audit_id = 94001'),
        ('version = version + 1, password_credential_id = 95002'),
        ('version = version + 1, binding_mode = ''LEGACY'', legacy_provenance_ref = gen_random_uuid()'),
        ('version = version + 1, password_input_profile = ''UTF8_EXACT_V1'''),
        ('version = version + 1, identity_evidence_ref = gen_random_uuid()'),
        ('version = version + 1, proofing_operator_ref = gen_random_uuid()'),
        ('version = version + 1, approving_operator_ref = gen_random_uuid()'),
        ('version = version + 1, created_at = created_at - interval ''1 second'''),
        ('version = version + 1, expires_at = expires_at + interval ''1 minute'''),
        ('version = version + 1, challenge_attempts = challenge_attempts + 2'),
        ('version = version + 1, password_attempts = 1'),
        ('version = version + 1, totp_attempts = 1'),
        ('version = version + 1, challenge_digest = decode(repeat(''03'',32),''hex'')'),
        ('version = version + 1, state = ''PASSWORD_VERIFIED'', challenge_digest = NULL, handle_digest = decode(repeat(''02'',32),''hex''),
            identity_verified_at = created_at, password_verified_at = created_at, password_valid_until = expires_at')
    ) AS cases(assignment) LOOP
        PERFORM pg_temp.expect_rejection(
            format('UPDATE faceaccess_auth_internal.initial_admin_activation_flow SET %s WHERE flow_id = %L',test_case.assignment,flow_id_a),'23514','');
    END LOOP;

    UPDATE faceaccess_auth_internal.initial_admin_activation_flow
    SET version = 1, state = 'PASSWORD_PENDING', challenge_attempts = 1,
        identity_verified_at = pending.identity_verified_at, challenge_digest = NULL, handle_digest = pending.handle_digest
    WHERE flow_id = flow_id_a;
    UPDATE faceaccess_auth_internal.initial_admin_activation_flow
    SET version = 2, claim_id = gen_random_uuid(), claim_kind = 'PASSWORD',
        claim_expires_at = pending.identity_verified_at + interval '30 seconds', password_attempts = 1
    WHERE flow_id = flow_id_a;
    FOR test_case IN SELECT * FROM (VALUES
        ('version = version + 1, claim_id = gen_random_uuid()'),
        ('version = version + 1, claim_expires_at = claim_expires_at + interval ''1 second'''),
        ('version = version + 1, identity_verified_at = identity_verified_at + interval ''1 second'''),
        ('version = version + 1, password_attempts = 0'),
        ('version = version + 1, challenge_attempts = 0'),
        ('version = version + 1, handle_digest = decode(repeat(''03'',32),''hex'')')
    ) AS cases(assignment) LOOP
        PERFORM pg_temp.expect_rejection(
            format('UPDATE faceaccess_auth_internal.initial_admin_activation_flow SET %s WHERE flow_id = %L',test_case.assignment,flow_id_a),'23514','');
    END LOOP;

    UPDATE faceaccess_auth_internal.initial_admin_activation_flow
    SET version = 3, state = 'PASSWORD_VERIFIED', password_verified_at = verified.password_verified_at,
        password_valid_until = verified.password_valid_until, handle_digest = decode(repeat('03',32),'hex'),
        claim_id = NULL, claim_kind = NULL, claim_expires_at = NULL
    WHERE flow_id = flow_id_a;
    UPDATE faceaccess_auth_internal.initial_admin_activation_flow
    SET version = 4, state = 'TOTP_PENDING', factor_credential_id = 95004
    WHERE flow_id = flow_id_a;
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess_auth_internal.initial_admin_activation_flow SET version = 5, factor_credential_id = 95005 WHERE flow_id = %L',flow_id_a),'23514','');
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess_auth_internal.initial_admin_activation_flow SET version = 5, password_valid_until = expires_at WHERE flow_id = %L',flow_id_a),'23514','');
    UPDATE faceaccess_auth_internal.initial_admin_activation_flow
    SET version = 5, state = 'ACTIVATED', closed_at = verified.password_verified_at + interval '1 second',
        close_reason = 'ACTIVATED', handle_digest = NULL
    WHERE flow_id = flow_id_a;
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess_auth_internal.initial_admin_activation_flow SET version = 6 WHERE flow_id = %L',flow_id_a),'23514','');

    variant := base;
    variant.flow_id := gen_random_uuid();
    -- Reissue structurally possible after closure (business rules tested separately).
    PERFORM pg_temp.insert_flow(variant);
    UPDATE faceaccess_auth_internal.initial_admin_activation_flow
    SET version = 1, state = 'EXPIRED', closed_at = now(), close_reason = 'DEADLINE', challenge_digest = NULL
    WHERE flow_id = variant.flow_id;
    variant.flow_id := gen_random_uuid();
    variant.binding_mode := 'LEGACY';
    variant.password_input_profile := 'UTF8_EXACT_V1';
    variant.legacy_provenance_ref := gen_random_uuid();
    PERFORM pg_temp.insert_flow(variant);
    UPDATE faceaccess_auth_internal.initial_admin_activation_flow
    SET version = 1, state = 'CANCELLED', closed_at = now(), close_reason = 'OPERATOR_CANCEL', challenge_digest = NULL
    WHERE flow_id = variant.flow_id;
END;
$cases$;

-- Probe-only grants in this transaction. Existing restrictive tenant policy remains in effect.
GRANT USAGE ON SCHEMA faceaccess, faceaccess_auth_internal TO faceaccess_runtime;
GRANT EXECUTE ON FUNCTION faceaccess.current_tenant_id(), faceaccess.set_tenant_context(bigint) TO faceaccess_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON faceaccess_auth_internal.initial_admin_activation_flow TO faceaccess_runtime;
CREATE POLICY fixture_flow_select ON faceaccess_auth_internal.initial_admin_activation_flow FOR SELECT TO faceaccess_runtime USING (true);
CREATE POLICY fixture_flow_insert ON faceaccess_auth_internal.initial_admin_activation_flow FOR INSERT TO faceaccess_runtime WITH CHECK (true);
SET LOCAL ROLE faceaccess_runtime;
DO $rls$
DECLARE
    variant faceaccess_auth_internal.initial_admin_activation_flow%ROWTYPE;
BEGIN
    IF EXISTS (SELECT FROM faceaccess_auth_internal.initial_admin_activation_flow) THEN
        RAISE EXCEPTION 'Private flow rows visible without tenant context';
    END IF;
    PERFORM faceaccess.set_tenant_context(91001);
    IF (SELECT count(*) FROM faceaccess_auth_internal.initial_admin_activation_flow) <> 3
       OR EXISTS (SELECT FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE organization_id <> 91001) THEN
        RAISE EXCEPTION 'Flow tenant scope is incorrect';
    END IF;
    SELECT * INTO STRICT variant FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE state = 'ACTIVATED';
    variant.organization_id := 91002;
    variant.flow_id := gen_random_uuid();
    BEGIN
        INSERT INTO faceaccess_auth_internal.initial_admin_activation_flow SELECT (variant).*;
        RAISE EXCEPTION 'Cross-tenant flow insert succeeded';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    UPDATE faceaccess_auth_internal.initial_admin_activation_flow SET version = version + 1;
    IF FOUND THEN RAISE EXCEPTION 'Generic writer updated a flow'; END IF;
    DELETE FROM faceaccess_auth_internal.initial_admin_activation_flow;
    IF FOUND THEN RAISE EXCEPTION 'Generic writer deleted a flow'; END IF;
END;
$rls$;
RESET ROLE;

SET LOCAL ROLE faceaccess_activation_approval_owner;
DO $cross_update$
BEGIN
    UPDATE faceaccess_auth_internal.initial_admin_activation_flow SET version = version + 1
    WHERE organization_id = 91002;
    IF FOUND THEN RAISE EXCEPTION 'Approval owner updated another tenant flow'; END IF;
END;
$cross_update$;
RESET ROLE;

DO $deletion$
DECLARE
    principal text;
    statement text;
BEGIN
    FOREACH principal IN ARRAY ARRAY['faceaccess_activation_approval','faceaccess_admin_password_verifier',
        'faceaccess_admin_mfa_verifier','faceaccess_activation_approval_owner','faceaccess_activation_finalize_owner',
        'faceaccess_activation_totp_owner','faceaccess_activation_password_lookup_owner','faceaccess_activation_password_result_owner']
    LOOP
        IF has_table_privilege(principal,'faceaccess_auth_internal.initial_admin_activation_flow','DELETE, TRUNCATE') THEN
            RAISE EXCEPTION 'Unexpected flow deletion grant';
        END IF;
    END LOOP;
    FOREACH statement IN ARRAY ARRAY[
        'DELETE FROM faceaccess.user_credential WHERE organization_id = 91001 AND credential_id = 95001',
        'DELETE FROM faceaccess.user_credential WHERE organization_id = 91001 AND credential_id = 95004',
        'DELETE FROM faceaccess.audit_log WHERE organization_id = 91001 AND audit_log_id = 94001',
        'DELETE FROM faceaccess.audit_log WHERE organization_id = 91001 AND audit_log_id = 94002',
        'DELETE FROM faceaccess.app_user WHERE organization_id = 91001 AND user_id = 93001',
        'DELETE FROM faceaccess.role WHERE organization_id = 91002 AND role_id = 92002',
        'DELETE FROM faceaccess.organization WHERE organization_id = 91002'
    ] LOOP
        BEGIN
            EXECUTE statement;
            RAISE EXCEPTION 'Referenced parent could be deleted';
        EXCEPTION WHEN foreign_key_violation THEN NULL;
        END;
    END LOOP;
    -- Simulate only the dependency ordering in a rolled-back superuser fixture.
    DELETE FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE organization_id = 91001 AND closed_at IS NOT NULL;
    DELETE FROM faceaccess.user_credential WHERE organization_id = 91001 AND user_id = 93001;
    DELETE FROM faceaccess.app_user WHERE organization_id = 91001 AND user_id = 93001;
    IF (SELECT count(*) FROM faceaccess.audit_log WHERE organization_id = 91001) <> 2
        OR NOT EXISTS (SELECT FROM faceaccess_auth_internal.initial_admin_activation_flow WHERE organization_id = 91002) THEN
        RAISE EXCEPTION 'Ordered cleanup did not preserve unrelated rows and receipts';
    END IF;
END;
$deletion$;

ROLLBACK;
\echo A03 flow columns, keys, tenant boundaries, state guards and deletion restrictions passed.
