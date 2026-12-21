-- Execute after migrations 0001 and 0002 on a disposable cluster.
\set ON_ERROR_STOP on
DO $guard$
BEGIN
    IF current_database() <> 'faceaccess_role_test' THEN
        RAISE EXCEPTION 'Migration 0002 tests require the disposable faceaccess_role_test database';
    END IF;
END;
$guard$;

BEGIN;
SET LOCAL search_path = pg_catalog;

CREATE FUNCTION pg_temp.expect_rejection(statement text, expected_state text, expected_constraint text)
RETURNS void LANGUAGE plpgsql AS $test$
DECLARE
    actual_constraint text;
BEGIN
    EXECUTE statement;
    RAISE EXCEPTION 'Expected rejection by %', expected_constraint;
EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS actual_constraint = CONSTRAINT_NAME;
    IF SQLSTATE <> expected_state OR actual_constraint IS DISTINCT FROM expected_constraint THEN
        RAISE;
    END IF;
END;
$test$;

DO $test$
DECLARE
    expected record;
    physical_table oid;
    service_role name;
    object_id oid;
BEGIN
    IF (SELECT array_agg(version ORDER BY version) FROM faceaccess.schema_migrations)
       IS DISTINCT FROM ARRAY[1, 2] THEN
        RAISE EXCEPTION 'Expected only migrations 0001 and 0002 in history';
    END IF;
    IF (SELECT count(*) FROM pg_tables WHERE schemaname = 'faceaccess' AND tablename <> 'schema_migrations') <> 7 THEN
        RAISE EXCEPTION 'Expected seven application tables after 0002';
    END IF;
    FOR expected IN
        SELECT * FROM (VALUES
            ('organization', 'organization_id,name,slug,address,is_active,created_at,updated_at,deleted_at', 'organization_id'),
            ('role', 'organization_id,role_id,name,description,is_system_role,created_at', 'organization_id,role_id'),
            ('role_capability', 'organization_id,role_id,capability_code', 'organization_id,role_id,capability_code'),
            ('app_user', 'organization_id,user_id,role_id,first_name,last_name,username,email_encrypted,email_verified_at,phone_encrypted,phone_verified_at,is_active,created_at,updated_at,deleted_at', 'organization_id,user_id'),
            ('user_credential', 'organization_id,credential_id,user_id,credential_type,secret_hash,mfa_secret_encrypted,mfa_key_ref,mfa_last_counter,mfa_enrolled_at,failed_attempts,locked_until,created_at,last_used_at,expires_at,revoked_at', 'organization_id,credential_id'),
            ('auth_session', 'organization_id,session_id,user_id,created_at,expires_at,last_seen_at,idle_expires_at,authentication_method,mfa_verified_at,revoked_at,revocation_reason,ip_address,user_agent', 'organization_id,session_id'),
            ('auth_refresh_token', 'organization_id,refresh_token_id,session_id,token_hash,issued_at,expires_at,consumed_at,revoked_at', 'organization_id,refresh_token_id')
        ) AS e(table_name, columns, pk)
    LOOP
        physical_table := to_regclass(format('faceaccess.%I', expected.table_name));
        IF (SELECT string_agg(attname::text, ',' ORDER BY attnum)
            FROM pg_attribute WHERE attrelid = physical_table AND attnum > 0 AND NOT attisdropped)
            IS DISTINCT FROM expected.columns
           OR (SELECT string_agg(a.attname::text, ',' ORDER BY k.ordinality)
               FROM pg_constraint c CROSS JOIN LATERAL unnest(c.conkey) WITH ORDINALITY AS k(attnum, ordinality)
               JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
               WHERE c.conrelid = physical_table AND c.contype = 'p') IS DISTINCT FROM expected.pk
           OR NOT EXISTS (SELECT FROM pg_class WHERE oid = physical_table AND relowner = 'faceaccess_owner'::regrole) THEN
            RAISE EXCEPTION 'Column, primary key or owner mismatch on %', expected.table_name;
        END IF;
    END LOOP;

    FOR expected IN
        SELECT * FROM (VALUES
            ('app_user_tenant_name_idx', 'organization_id, last_name, first_name', false, false),
            ('app_user_tenant_role_idx', 'organization_id, role_id', false, false),
            ('user_credential_tenant_user_idx', 'organization_id, user_id', false, false),
            ('auth_session_tenant_user_expiry_idx', 'organization_id, user_id, expires_at', false, false),
            ('auth_refresh_token_tenant_session_idx', 'organization_id, session_id', false, false),
            ('user_credential_one_unrevoked_factor_idx', 'organization_id, user_id, credential_type', true, true),
            ('auth_refresh_token_one_current_idx', 'organization_id, session_id', true, true)
        ) AS e(index_name, keys, unique_index, partial_index)
    LOOP
        IF NOT EXISTS (
            SELECT FROM pg_index i
            WHERE i.indexrelid = to_regclass(format('faceaccess.%I', expected.index_name))
              AND i.indisvalid AND i.indisunique = expected.unique_index
              AND (i.indpred IS NOT NULL) = expected.partial_index
              AND strpos(pg_get_indexdef(i.indexrelid), '(' || expected.keys || ')') > 0
        ) THEN
            RAISE EXCEPTION 'Missing or invalid index %', expected.index_name;
        END IF;
    END LOOP;

    FOREACH service_role IN ARRAY ARRAY[
        'public', 'faceaccess_runtime', 'faceaccess_authentication', 'faceaccess_provisioning',
        'faceaccess_notification', 'faceaccess_retention'
    ]::name[] LOOP
        IF has_schema_privilege(service_role, 'faceaccess', 'USAGE, CREATE')
           OR has_function_privilege(service_role, 'faceaccess.reject_identity_change()', 'EXECUTE') THEN
            RAISE EXCEPTION 'Unexpected schema or function access for %', service_role;
        END IF;
        FOR object_id IN SELECT oid FROM pg_class WHERE relnamespace = 'faceaccess'::regnamespace AND relkind = 'r' LOOP
            IF has_any_column_privilege(service_role, object_id, 'SELECT, INSERT, UPDATE, REFERENCES')
               OR has_table_privilege(service_role, object_id, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN') THEN
                RAISE EXCEPTION 'Unexpected table access for %', service_role;
            END IF;
        END LOOP;
        FOR object_id IN SELECT oid FROM pg_class WHERE relnamespace = 'faceaccess'::regnamespace AND relkind = 'S' LOOP
            IF has_sequence_privilege(service_role, object_id, 'SELECT, USAGE, UPDATE') THEN
                RAISE EXCEPTION 'Unexpected sequence access for %', service_role;
            END IF;
        END LOOP;
    END LOOP;
END;
$test$;

DO $test$
DECLARE
    tenant_a bigint;
    tenant_b bigint;
    role_a bigint;
    role_b bigint;
    user_a bigint;
    user_b bigint;
    session_a bigint;
    session_b bigint;
    token_a bigint;
    at_time constant timestamptz := '2026-01-01 00:00:00+00';
BEGIN
    INSERT INTO faceaccess.organization (name, slug, address, updated_at)
    VALUES ('Test A', 'fixture-a', 'Synthetic', at_time)
    RETURNING organization_id INTO tenant_a;
    INSERT INTO faceaccess.organization (name, slug, address, updated_at)
    VALUES ('Test B', 'fixture-b', 'Synthetic', at_time)
    RETURNING organization_id INTO tenant_b;

    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess.organization SET slug = %L WHERE organization_id = %s', ' Fixture-A ', tenant_a
    ), '23514', 'organization_slug_normalized');
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess.organization SET slug = %L WHERE organization_id = %s', 'fixture-a', tenant_b
    ), '23505', 'organization_slug_key');
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess.organization SET deleted_at = CURRENT_TIMESTAMP WHERE organization_id = %s', tenant_a
    ), '23514', 'organization_deleted_inactive');

    INSERT INTO faceaccess.role (organization_id, name) VALUES (tenant_a, 'Fixture role') RETURNING role_id INTO role_a;
    INSERT INTO faceaccess.role (organization_id, name) VALUES (tenant_b, 'Fixture role') RETURNING role_id INTO role_b;
    INSERT INTO faceaccess.role_capability VALUES (tenant_a, role_a, 'manage_users');
    PERFORM pg_temp.expect_rejection(format(
        'INSERT INTO faceaccess.role_capability VALUES (%s, %s, %L)', tenant_b, role_a, 'manage_users'
    ), '23503', 'role_capability_role_fk');

    INSERT INTO faceaccess.app_user (organization_id, role_id, first_name, last_name, username, updated_at)
    VALUES (tenant_a, role_a, 'Test', 'Person', 'fixture', at_time) RETURNING user_id INTO user_a;
    INSERT INTO faceaccess.app_user (organization_id, role_id, first_name, last_name, username, updated_at)
    VALUES (tenant_b, role_b, 'Test', 'Person', 'fixture', at_time) RETURNING user_id INTO user_b;
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess.app_user SET role_id = %s WHERE user_id = %s', role_a, user_b
    ), '23503', 'app_user_role_fk');
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess.app_user SET email_verified_at = CURRENT_TIMESTAMP WHERE user_id = %s', user_a
    ), '23514', 'app_user_email_verification');
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess.app_user SET phone_verified_at = CURRENT_TIMESTAMP WHERE user_id = %s', user_a
    ), '23514', 'app_user_phone_verification');
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess.app_user SET username = %L WHERE user_id = %s', 'Fixture', user_a
    ), '23514', 'app_user_username_normalized');
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess.app_user SET deleted_at = CURRENT_TIMESTAMP WHERE user_id = %s', user_a
    ), '23514', 'app_user_deleted_inactive');
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess.app_user SET organization_id = %s, role_id = %s WHERE user_id = %s', tenant_b, role_b, user_a
    ), '23514', 'immutable_identity');
    PERFORM pg_temp.expect_rejection(format(
        'DELETE FROM faceaccess.role WHERE organization_id = %s AND role_id = %s', tenant_a, role_a
    ), '23503', 'app_user_role_fk');

    INSERT INTO faceaccess.user_credential (organization_id, user_id, credential_type, secret_hash)
    VALUES (tenant_a, user_a, 'PASSWORD', 'synthetic-verifier');
    PERFORM pg_temp.expect_rejection(format(
        'INSERT INTO faceaccess.user_credential (organization_id,user_id,credential_type,secret_hash)
         VALUES (%s,%s,%L,%L)', tenant_b, user_a, 'PASSWORD', 'synthetic-verifier'
    ), '23503', 'user_credential_user_fk');
    PERFORM pg_temp.expect_rejection(format(
        'INSERT INTO faceaccess.user_credential (organization_id,user_id,credential_type,secret_hash)
         VALUES (%s,%s,%L,%L)', tenant_a, user_a, 'PASSWORD', 'second-verifier'
    ), '23505', 'user_credential_one_unrevoked_factor_idx');
    PERFORM pg_temp.expect_rejection(format(
        'INSERT INTO faceaccess.user_credential (organization_id,user_id,credential_type) VALUES (%s,%s,%L)',
        tenant_a, user_a, 'RECOVERY_CODE'
    ), '23514', 'user_credential_shape');
    PERFORM pg_temp.expect_rejection(format(
        'INSERT INTO faceaccess.user_credential (organization_id,user_id,credential_type,mfa_key_ref)
         VALUES (%s,%s,%L,%L)', tenant_a, user_a, 'TOTP', 'fixture-key'
    ), '23514', 'user_credential_shape');
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess.user_credential SET mfa_last_counter = 0 WHERE user_id = %s', user_a
    ), '23514', 'user_credential_shape');
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess.user_credential SET failed_attempts = -1 WHERE user_id = %s', user_a
    ), '23514', 'user_credential_counters');
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess.user_credential SET expires_at = created_at WHERE user_id = %s', user_a
    ), '23514', 'user_credential_dates');
    UPDATE faceaccess.user_credential SET revoked_at = created_at WHERE user_id = user_a;
    INSERT INTO faceaccess.user_credential (organization_id, user_id, credential_type, secret_hash)
    VALUES (tenant_a, user_a, 'PASSWORD', 'replacement-verifier'),
           (tenant_a, user_a, 'RECOVERY_CODE', 'fixture-code-one'),
           (tenant_a, user_a, 'RECOVERY_CODE', 'fixture-code-two');
    INSERT INTO faceaccess.user_credential
        (organization_id, user_id, credential_type, mfa_secret_encrypted, mfa_key_ref)
    VALUES (tenant_a, user_a, 'TOTP', decode('01', 'hex'), 'fixture-key');
    PERFORM pg_temp.expect_rejection(format(
        'INSERT INTO faceaccess.user_credential (organization_id,user_id,credential_type,mfa_secret_encrypted,mfa_key_ref)
         VALUES (%s,%s,%L,decode(%L,%L),%L)', tenant_a, user_a, 'TOTP', '02', 'hex', 'fixture-key'
    ), '23505', 'user_credential_one_unrevoked_factor_idx');

    INSERT INTO faceaccess.auth_session
        (organization_id, user_id, created_at, expires_at, last_seen_at, idle_expires_at, authentication_method)
    VALUES (tenant_a, user_a, at_time, at_time + interval '1 hour', at_time, at_time + interval '30 minutes', 'PASSWORD')
    RETURNING session_id INTO session_a;
    INSERT INTO faceaccess.auth_session
        (organization_id, user_id, created_at, expires_at, last_seen_at, idle_expires_at, authentication_method)
    VALUES (tenant_b, user_b, at_time, at_time + interval '1 hour', at_time, at_time + interval '30 minutes', 'PASSWORD')
    RETURNING session_id INTO session_b;
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess.auth_session SET user_id = %s WHERE session_id = %s', user_a, session_b
    ), '23514', 'immutable_identity');
    PERFORM pg_temp.expect_rejection(format(
        'INSERT INTO faceaccess.auth_session
         (organization_id,user_id,created_at,expires_at,last_seen_at,idle_expires_at,authentication_method)
         VALUES (%s,%s,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP + interval ''1 hour'',CURRENT_TIMESTAMP,
                 CURRENT_TIMESTAMP + interval ''30 minutes'',''PASSWORD'')', tenant_b, user_a
    ), '23503', 'auth_session_user_fk');
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess.auth_session SET idle_expires_at = expires_at + interval ''1 second'' WHERE session_id = %s', session_a
    ), '23514', 'auth_session_dates');
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess.auth_session SET revocation_reason = %L WHERE session_id = %s', 'fixture', session_a
    ), '23514', 'auth_session_revocation_reason');

    INSERT INTO faceaccess.auth_refresh_token (organization_id, session_id, token_hash, issued_at, expires_at)
    VALUES (tenant_a, session_a, decode(repeat('ab', 32), 'hex'), at_time, at_time + interval '1 hour')
    RETURNING refresh_token_id INTO token_a;
    PERFORM pg_temp.expect_rejection(format(
        'INSERT INTO faceaccess.auth_refresh_token (organization_id,session_id,token_hash,expires_at)
         VALUES (%s,%s,decode(repeat(''cd'',32),''hex''),CURRENT_TIMESTAMP + interval ''1 hour'')', tenant_b, session_a
    ), '23503', 'refresh_token_session_fk');
    PERFORM pg_temp.expect_rejection(format(
        'INSERT INTO faceaccess.auth_refresh_token (organization_id,session_id,token_hash,expires_at)
         VALUES (%s,%s,decode(repeat(''ab'',32),''hex''),CURRENT_TIMESTAMP + interval ''1 hour'')', tenant_b, session_b
    ), '23505', 'auth_refresh_token_token_hash_key');
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess.auth_refresh_token SET token_hash = decode(''ab'',''hex'') WHERE refresh_token_id = %s', token_a
    ), '23514', 'refresh_token_hash_length');
    PERFORM pg_temp.expect_rejection(format(
        'UPDATE faceaccess.auth_refresh_token SET consumed_at = issued_at - interval ''1 second'' WHERE refresh_token_id = %s', token_a
    ), '23514', 'refresh_token_dates');
    PERFORM pg_temp.expect_rejection(format(
        'INSERT INTO faceaccess.auth_refresh_token (organization_id,session_id,token_hash,expires_at)
         VALUES (%s,%s,decode(repeat(''cd'',32),''hex''),CURRENT_TIMESTAMP + interval ''1 hour'')', tenant_a, session_a
    ), '23505', 'auth_refresh_token_one_current_idx');
    UPDATE faceaccess.auth_refresh_token SET consumed_at = at_time WHERE refresh_token_id = token_a;
    INSERT INTO faceaccess.auth_refresh_token (organization_id, session_id, token_hash, issued_at, expires_at)
    VALUES (tenant_a, session_a, decode(repeat('cd', 32), 'hex'), at_time, at_time + interval '1 hour');

    DELETE FROM faceaccess.app_user WHERE organization_id = tenant_a AND user_id = user_a;
    IF EXISTS (SELECT FROM faceaccess.user_credential WHERE organization_id = tenant_a)
       OR EXISTS (SELECT FROM faceaccess.auth_session WHERE organization_id = tenant_a)
       OR EXISTS (SELECT FROM faceaccess.auth_refresh_token WHERE organization_id = tenant_a)
       OR NOT EXISTS (SELECT FROM faceaccess.app_user WHERE organization_id = tenant_b AND user_id = user_b) THEN
        RAISE EXCEPTION 'User deletion cascade affected the wrong rows';
    END IF;
    DELETE FROM faceaccess.role WHERE organization_id = tenant_a AND role_id = role_a;
    IF EXISTS (SELECT FROM faceaccess.role_capability WHERE organization_id = tenant_a) THEN
        RAISE EXCEPTION 'Role deletion did not cascade to capabilities';
    END IF;
END;
$test$;

ROLLBACK;
\echo Migration 0002 tenant, credential, session and privilege checks passed.
