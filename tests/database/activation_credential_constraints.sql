\set ON_ERROR_STOP on
BEGIN;
DO $guard$
BEGIN
    IF current_database() <> 'faceaccess_role_test'
        OR current_setting('server_version_num') <> '170012'
        OR current_setting('data_directory') NOT LIKE '%faceaccess-pg-test-%' THEN
        RAISE EXCEPTION 'A02 requires the disposable PostgreSQL 17.12 harness';
    END IF;
END;
$guard$;
\ir _expect_rejection.sql

DO $catalog$
BEGIN
    IF NOT EXISTS (
        SELECT FROM pg_attribute WHERE attrelid = 'faceaccess.user_credential'::regclass
            AND attname = 'mfa_factor_id' AND atttypid = 'uuid'::regtype AND NOT attnotnull AND NOT atthasdef
    ) OR (
        SELECT count(*) FROM pg_constraint WHERE conrelid = 'faceaccess.user_credential'::regclass
            AND convalidated AND (conname, pg_get_constraintdef(oid)) IN (
                ('user_credential_pkey', 'PRIMARY KEY (organization_id, credential_id)'),
                ('credential_same_subject_key', 'UNIQUE (organization_id, user_id, credential_id)'),
                ('user_credential_organization_id_fkey', 'FOREIGN KEY (organization_id) REFERENCES faceaccess.organization(organization_id) ON DELETE RESTRICT'),
                ('user_credential_user_fk', 'FOREIGN KEY (organization_id, user_id) REFERENCES faceaccess.app_user(organization_id, user_id) ON DELETE CASCADE')
            )
    ) <> 4 OR (
        SELECT count(*) FROM pg_constraint
        WHERE contype = 'f' AND confrelid = 'faceaccess.user_credential'::regclass AND convalidated
            AND conindid = 'faceaccess.credential_same_subject_key'::regclass
    ) <> 2 OR NOT EXISTS (
        SELECT FROM pg_index WHERE indexrelid = 'faceaccess.user_credential_tenant_user_idx'::regclass AND indisvalid
            AND pg_get_indexdef(indexrelid, 1, false) = 'organization_id'
            AND pg_get_indexdef(indexrelid, 2, false) = 'user_id'
    ) THEN
        RAISE EXCEPTION 'Unexpected credential column, key, FK or index definition';
    END IF;
END;
$catalog$;

-- Bind only synthetic values; shape cases exercise the table independently of the app verifiers.
CREATE FUNCTION pg_temp.insert_credential(p_row faceaccess.user_credential)
RETURNS bigint LANGUAGE sql AS $test$
    INSERT INTO faceaccess.user_credential (organization_id, user_id, credential_type, secret_hash,
        mfa_factor_id, mfa_secret_encrypted, mfa_key_ref, mfa_last_counter, mfa_enrolled_at,
        failed_attempts, created_at, expires_at, revoked_at, last_used_at)
    VALUES (p_row.organization_id, p_row.user_id, p_row.credential_type, p_row.secret_hash,
        p_row.mfa_factor_id, p_row.mfa_secret_encrypted, p_row.mfa_key_ref, p_row.mfa_last_counter, p_row.mfa_enrolled_at,
        p_row.failed_attempts, p_row.created_at, p_row.expires_at, p_row.revoked_at, p_row.last_used_at)
    RETURNING credential_id;
$test$;

DO $cases$
DECLARE
    subject faceaccess.app_user%ROWTYPE;
    peer faceaccess.app_user%ROWTYPE;
    factor faceaccess.user_credential%ROWTYPE;
    variant faceaccess.user_credential%ROWTYPE;
    test_case record;
    factor_id bigint;
    enrolled_id bigint;
    password_id bigint;
    recovery_id bigint;
BEGIN
    SELECT u.* INTO STRICT subject FROM faceaccess.app_user u
    WHERE NOT EXISTS (SELECT FROM faceaccess.user_credential c WHERE c.organization_id = u.organization_id AND c.user_id = u.user_id)
    ORDER BY u.organization_id, u.user_id LIMIT 1;
    SELECT u.* INTO STRICT peer FROM faceaccess.app_user u
    WHERE u.organization_id <> subject.organization_id
        AND NOT EXISTS (SELECT FROM faceaccess.user_credential c WHERE c.organization_id = u.organization_id AND c.user_id = u.user_id)
    ORDER BY u.organization_id, u.user_id LIMIT 1;

    factor.organization_id := subject.organization_id;
    factor.user_id := subject.user_id;
    factor.credential_type := 'TOTP';
    factor.created_at := CURRENT_TIMESTAMP;
    factor.failed_attempts := 0;
    factor.expires_at := factor.created_at + interval '1 minute';
    factor.mfa_factor_id := gen_random_uuid();
    factor.mfa_secret_encrypted := decode('010100000001' || repeat('00', 49), 'hex');
    factor.mfa_key_ref := 'synthetic-key-reference';

    FOR test_case IN SELECT * FROM (VALUES
        ('{"mfa_factor_id":null}', 'activation_totp_shape'),
        ('{"credential_type":"OTHER","mfa_factor_id":null}', 'user_credential_shape'),
        ('{"mfa_enrolled_at":"now"}', 'activation_totp_shape'),
        ('{"mfa_last_counter":0}', 'activation_totp_shape'),
        ('{"mfa_enrolled_at":"now","mfa_last_counter":0,"last_used_at":null}', 'activation_totp_shape'),
        ('{"expires_at":null}', 'activation_totp_shape'),
        ('{"mfa_key_ref":null}', 'activation_totp_envelope'),
        ('{"mfa_key_ref":"   "}', 'activation_totp_envelope'),
        (jsonb_build_object('mfa_key_ref', repeat('x', 257))::text, 'activation_totp_envelope'),
        ('{"mfa_secret_encrypted":null}', 'activation_totp_envelope'),
        (jsonb_build_object('mfa_secret_encrypted', '\x' || repeat('00', 54))::text, 'activation_totp_envelope'),
        (jsonb_build_object('mfa_secret_encrypted', '\x' || repeat('00', 4151))::text, 'activation_totp_envelope'),
        (jsonb_build_object('mfa_secret_encrypted', '\x020100000001' || repeat('00', 49))::text, 'activation_totp_envelope'),
        (jsonb_build_object('mfa_secret_encrypted', '\x010200000001' || repeat('00', 49))::text, 'activation_totp_envelope'),
        (jsonb_build_object('mfa_secret_encrypted', '\x010100000002' || repeat('00', 49))::text, 'activation_totp_envelope'),
        ('{"expires_at":"now"}', 'user_credential_dates'),
        ('{"revoked_at":"yesterday"}', 'user_credential_dates'),
        ('{"last_used_at":"yesterday"}', 'user_credential_dates'),
        ('{"failed_attempts":-1}', 'user_credential_counters'),
        ('{"mfa_enrolled_at":"now","mfa_last_counter":-1,"last_used_at":"now"}', 'user_credential_counters'),
        ('{"mfa_enrolled_at":"yesterday","mfa_last_counter":0,"last_used_at":"now"}', 'user_credential_dates')
    ) AS cases(delta, constraint_name) LOOP
        variant := jsonb_populate_record(factor, test_case.delta::jsonb);
        PERFORM pg_temp.expect_rejection(
            format('SELECT pg_temp.insert_credential(%L::faceaccess.user_credential)', variant),
            '23514', test_case.constraint_name);
    END LOOP;
    PERFORM pg_temp.expect_rejection(
        format('SELECT jsonb_populate_record(%L::faceaccess.user_credential, %L::jsonb)',
            factor, '{"mfa_factor_id":"invalid-uuid"}'), '22P02', '');

    variant := factor;
    variant.user_id := peer.user_id;
    PERFORM pg_temp.expect_rejection(
        format('SELECT pg_temp.insert_credential(%L::faceaccess.user_credential)', variant),
        '23503', 'user_credential_user_fk');

    factor_id := pg_temp.insert_credential(factor);
    variant := factor;
    variant.mfa_factor_id := gen_random_uuid();
    PERFORM pg_temp.expect_rejection(
        format('SELECT pg_temp.insert_credential(%L::faceaccess.user_credential)', variant),
        '23505', 'user_credential_one_unrevoked_factor_idx');

    PERFORM pg_temp.expect_rejection(
        format('UPDATE faceaccess.user_credential SET mfa_enrolled_at = CURRENT_TIMESTAMP, mfa_last_counter = 0,
            last_used_at = CURRENT_TIMESTAMP WHERE organization_id = %s AND credential_id = %s',
            subject.organization_id, factor_id), '23514', '');
    UPDATE faceaccess.user_credential SET revoked_at = CURRENT_TIMESTAMP, expires_at = NULL
    WHERE organization_id = subject.organization_id AND credential_id = factor_id;
    PERFORM pg_temp.expect_rejection(
        format('SELECT pg_temp.insert_credential(%L::faceaccess.user_credential)', factor),
        '23505', 'credential_totp_factor_uuid_idx');

    variant := factor;
    variant.organization_id := peer.organization_id;
    variant.user_id := peer.user_id;
    variant.mfa_secret_encrypted := decode('010100001000' || repeat('00', 4144), 'hex');
    variant.mfa_key_ref := repeat('x', 256);
    PERFORM pg_temp.insert_credential(variant);

    variant := factor;
    variant.mfa_factor_id := gen_random_uuid();
    variant.expires_at := NULL;
    variant.mfa_enrolled_at := variant.created_at;
    variant.last_used_at := variant.created_at;
    variant.mfa_last_counter := 42;
    enrolled_id := pg_temp.insert_credential(variant);

    variant := factor;
    variant.credential_type := 'PASSWORD';
    variant.secret_hash := 'synthetic-format-fixture';
    variant.mfa_secret_encrypted := NULL;
    variant.mfa_key_ref := NULL;
    PERFORM pg_temp.expect_rejection(
        format('SELECT pg_temp.insert_credential(%L::faceaccess.user_credential)', variant),
        '23514', 'activation_totp_shape');
    variant.credential_type := 'RECOVERY_CODE';
    PERFORM pg_temp.expect_rejection(
        format('SELECT pg_temp.insert_credential(%L::faceaccess.user_credential)', variant),
        '23514', 'activation_totp_shape');
    variant.mfa_factor_id := NULL;
    recovery_id := pg_temp.insert_credential(variant);
    PERFORM pg_temp.insert_credential(variant);
    variant.credential_type := 'PASSWORD';
    password_id := pg_temp.insert_credential(variant);
    PERFORM pg_temp.expect_rejection(
        format('SELECT pg_temp.insert_credential(%L::faceaccess.user_credential)', variant),
        '23505', 'user_credential_one_unrevoked_factor_idx');

    FOR test_case IN SELECT * FROM (VALUES
        (password_id, 'credential_type = ''RECOVERY_CODE''', ''),
        (password_id, 'created_at = created_at - interval ''1 second''', ''),
        (recovery_id, 'secret_hash = ''different synthetic fixture''', ''),
        (password_id, format('user_id = %s', peer.user_id), 'immutable_identity'),
        (factor_id, 'mfa_factor_id = gen_random_uuid()', ''),
        (factor_id, 'mfa_secret_encrypted = set_byte(mfa_secret_encrypted, 18, 1)', ''),
        (factor_id, 'mfa_key_ref = ''different synthetic reference''', ''),
        (factor_id, 'revoked_at = NULL', ''),
        (factor_id, 'revoked_at = revoked_at + interval ''1 second''', ''),
        (enrolled_id, 'mfa_last_counter = NULL', ''),
        (enrolled_id, 'mfa_enrolled_at = mfa_enrolled_at + interval ''1 second''', ''),
        (enrolled_id, 'mfa_enrolled_at = NULL', ''),
        (enrolled_id, 'last_used_at = last_used_at - interval ''1 second''', '')
    ) AS cases(id, assignment, constraint_name) LOOP
        PERFORM pg_temp.expect_rejection(
            format('UPDATE faceaccess.user_credential SET %s WHERE organization_id = %s AND credential_id = %s',
                test_case.assignment, subject.organization_id, test_case.id), '23514', test_case.constraint_name);
    END LOOP;
END;
$cases$;
ROLLBACK;
\echo A02 credential catalog, shape, tenant uniqueness, and immutable history checks passed.
