-- Execute after migration 0003 on a disposable cluster.
\set ON_ERROR_STOP on
DO $guard$
BEGIN
    IF current_database() <> 'faceaccess_role_test' THEN
        RAISE EXCEPTION 'Migration 0003 tests require the disposable faceaccess_role_test database';
    END IF;
END;
$guard$;

BEGIN;
SET LOCAL search_path = pg_catalog;
\ir _expect_rejection.sql

DO $test$
DECLARE
    expected record;
    table_id oid;
    service_role name;
BEGIN
    IF (SELECT array_agg(version ORDER BY version) FROM faceaccess.schema_migrations)
       IS DISTINCT FROM ARRAY[1, 2, 3] THEN
        RAISE EXCEPTION 'Expected only migrations 0001 through 0003';
    END IF;
    IF (SELECT array_agg(tablename::text COLLATE "C" ORDER BY tablename::text COLLATE "C")
        FROM pg_tables WHERE schemaname = 'faceaccess' AND tablename <> 'schema_migrations')
        IS DISTINCT FROM ARRAY[
            'access_plan', 'access_point', 'app_user', 'auth_refresh_token', 'auth_session', 'device',
            'location', 'organization', 'permission', 'role', 'role_capability', 'user_access_plan',
            'user_credential', 'zone'
        ] THEN
        RAISE EXCEPTION 'Expected exactly 14 application tables';
    END IF;

    FOR expected IN
        SELECT * FROM (VALUES
            ('location', 'location_id', 'organization_id,location_id,name,address,time_zone,is_active,created_at,updated_at'),
            ('zone', 'zone_id', 'organization_id,zone_id,location_id,name,description,is_active,created_at,updated_at'),
            ('access_point', 'access_point_id', 'organization_id,access_point_id,zone_id,name,type,status,is_active,created_at,updated_at'),
            ('device', 'device_id', 'organization_id,device_id,access_point_id,name,device_type,serial_number,firmware_version,certificate_fingerprint,status,is_active,last_seen_at,registered_at,revoked_at'),
            ('access_plan', 'plan_id', 'organization_id,plan_id,name,description,duration_days,price,currency_code,is_active,created_at,updated_at,deleted_at'),
            ('user_access_plan', 'user_access_plan_id', 'organization_id,user_access_plan_id,user_id,plan_id,start_at,end_at,status,assigned_by,assigned_at,updated_at'),
            ('permission', 'permission_id', 'organization_id,permission_id,user_id,plan_id,zone_id,start_at,end_at,start_time,end_time,status,granted_by,created_at,updated_at')
        ) AS e(table_name, id_column, columns)
    LOOP
        table_id := to_regclass(format('faceaccess.%I', expected.table_name));
        IF (SELECT string_agg(attname::text, ',' ORDER BY attnum) FROM pg_attribute
            WHERE attrelid = table_id AND attnum > 0 AND NOT attisdropped) IS DISTINCT FROM expected.columns
           OR NOT EXISTS (SELECT FROM pg_attribute WHERE attrelid = table_id
               AND attname = expected.id_column AND atttypid = 'bigint'::regtype AND attidentity = 'a')
           OR (SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = table_id AND contype = 'p')
               IS DISTINCT FROM format('PRIMARY KEY (organization_id, %I)', expected.id_column)
           OR NOT EXISTS (SELECT FROM pg_class WHERE oid = table_id AND relowner = 'faceaccess_owner'::regrole) THEN
            RAISE EXCEPTION 'Wrong columns, primary key, identity or owner on %', expected.table_name;
        END IF;
        FOREACH service_role IN ARRAY ARRAY[
            'public', 'faceaccess_runtime', 'faceaccess_authentication', 'faceaccess_provisioning',
            'faceaccess_notification', 'faceaccess_retention'
        ]::name[] LOOP
            IF has_schema_privilege(service_role, 'faceaccess', 'USAGE, CREATE')
               OR has_any_column_privilege(service_role, table_id, 'SELECT, INSERT, UPDATE, REFERENCES')
               OR has_table_privilege(service_role, table_id, 'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
               OR has_sequence_privilege(service_role,
                   pg_get_serial_sequence(format('faceaccess.%I', expected.table_name), expected.id_column),
                   'SELECT, USAGE, UPDATE') THEN
                RAISE EXCEPTION 'Unexpected access on % for %', expected.table_name, service_role;
            END IF;
        END LOOP;
    END LOOP;

    FOR expected IN
        SELECT * FROM (VALUES
            ('location_tenant_active_idx', 'organization_id, is_active'),
            ('zone_organization_id_location_id_name_key', 'organization_id, location_id, name'),
            ('access_point_organization_id_zone_id_name_key', 'organization_id, zone_id, name'),
            ('device_tenant_point_idx', 'organization_id, access_point_id'),
            ('user_access_plan_tenant_user_term_idx', 'organization_id, user_id, status, start_at, end_at'),
            ('user_access_plan_tenant_status_end_idx', 'organization_id, status, end_at'),
            ('user_access_plan_tenant_plan_idx', 'organization_id, plan_id'),
            ('user_access_plan_tenant_actor_idx', 'organization_id, assigned_by'),
            ('permission_tenant_user_zone_idx', 'organization_id, user_id, zone_id'),
            ('permission_tenant_plan_zone_idx', 'organization_id, plan_id, zone_id'),
            ('permission_tenant_zone_idx', 'organization_id, zone_id'),
            ('permission_tenant_actor_idx', 'organization_id, granted_by')
        ) AS e(index_name, keys)
    LOOP
        IF NOT EXISTS (
            SELECT FROM pg_index
            WHERE indexrelid = to_regclass(format('faceaccess.%I', expected.index_name))
              AND indisvalid AND strpos(pg_get_indexdef(indexrelid), '(' || expected.keys || ')') > 0
        ) THEN
            RAISE EXCEPTION 'Missing or invalid index %', expected.index_name;
        END IF;
    END LOOP;
END;
$test$;

-- Negative identity values keep fixtures independent of generated sequences.
INSERT INTO faceaccess.organization (organization_id, name, slug, address, updated_at) OVERRIDING SYSTEM VALUE
VALUES (-1, 'Fixture A', 'fixture-a', 'Synthetic address', now()),
       (-2, 'Fixture B', 'fixture-b', 'Synthetic address', now());
INSERT INTO faceaccess.role (organization_id, role_id, name) OVERRIDING SYSTEM VALUE
VALUES (-1, -11, 'Fixture role'), (-2, -21, 'Fixture role');
INSERT INTO faceaccess.app_user
    (organization_id, user_id, role_id, first_name, last_name, username, updated_at) OVERRIDING SYSTEM VALUE
VALUES (-1, -12, -11, 'Test', 'Subject', 'subject', now()),
       (-1, -13, -11, 'Test', 'Actor', 'actor', now()),
       (-2, -22, -21, 'Test', 'Subject', 'subject', now());
INSERT INTO faceaccess.location (organization_id, location_id, name, address, time_zone, updated_at)
OVERRIDING SYSTEM VALUE
VALUES (-1, -101, 'Facility', 'Synthetic address', 'Asia/Beirut', now()),
       (-1, -102, 'Other facility', 'Synthetic address', 'UTC', now()),
       (-2, -201, 'Facility', 'Synthetic address', 'UTC', now());
INSERT INTO faceaccess.zone (organization_id, zone_id, location_id, name, updated_at) OVERRIDING SYSTEM VALUE
VALUES (-1, -111, -101, 'Zone', now()), (-1, -112, -102, 'Zone', now()),
       (-2, -211, -201, 'Zone', now());
INSERT INTO faceaccess.access_point (organization_id, access_point_id, zone_id, name, type, updated_at)
OVERRIDING SYSTEM VALUE
VALUES (-1, -121, -111, 'Point', 'GATE', now()), (-1, -122, -112, 'Point', 'DOOR', now()),
       (-2, -221, -211, 'Point', 'TURNSTILE', now());
INSERT INTO faceaccess.device
    (organization_id, device_id, access_point_id, name, device_type, serial_number, certificate_fingerprint)
OVERRIDING SYSTEM VALUE
VALUES (-1, -131, -121, 'Terminal', 'TERMINAL', 'fixture-serial', decode(repeat('ab', 32), 'hex')),
       (-2, -231, -221, 'Controller', 'GATE_CONTROLLER', 'fixture-serial', NULL),
       (-1, -132, -121, 'Camera', 'CAMERA', NULL, NULL);
INSERT INTO faceaccess.access_plan (organization_id, plan_id, name, updated_at) OVERRIDING SYSTEM VALUE
VALUES (-1, -141, 'Plan', now()), (-1, -142, 'Other plan', now()), (-2, -241, 'Plan', now());

DO $test$
BEGIN
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.zone (organization_id, location_id, name, updated_at)
          VALUES (-1,-201,'Foreign location',now())$$, '23503', 'zone_location_fk');
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.access_point (organization_id, zone_id, name, type, updated_at)
          VALUES (-1,-211,'Foreign zone','DOOR',now())$$, '23503', 'access_point_zone_fk');
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.device (organization_id, access_point_id, name, device_type)
          VALUES (-1,-221,'Foreign point','TERMINAL')$$, '23503', 'device_access_point_fk');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.zone SET location_id=-102 WHERE zone_id=-111',
        '23514', 'immutable_identity');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.access_point SET zone_id=-112 WHERE access_point_id=-121',
        '23514', 'immutable_identity');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.device SET access_point_id=-122 WHERE device_id=-131',
        '23514', 'immutable_identity');
    PERFORM pg_temp.expect_rejection('DELETE FROM faceaccess.location WHERE location_id=-101',
        '23503', 'zone_location_fk');
    PERFORM pg_temp.expect_rejection($$UPDATE faceaccess.access_point SET type='UNKNOWN' WHERE access_point_id=-121$$,
        '23514', 'access_point_type');
    PERFORM pg_temp.expect_rejection($$UPDATE faceaccess.access_point SET status='BROKEN' WHERE access_point_id=-121$$,
        '23514', 'access_point_status');
    PERFORM pg_temp.expect_rejection($$UPDATE faceaccess.device SET device_type='DOOR' WHERE device_id=-131$$,
        '23514', 'device_type');
    PERFORM pg_temp.expect_rejection($$UPDATE faceaccess.device SET status='OPEN' WHERE device_id=-131$$,
        '23514', 'device_status');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.device SET certificate_fingerprint=decode('ab','hex') WHERE device_id=-231$$,
        '23514', 'device_fingerprint_length');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.device SET certificate_fingerprint=decode(repeat('ab',32),'hex') WHERE device_id=-231$$,
        '23505', 'device_certificate_fingerprint_key');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.device SET serial_number='fixture-serial' WHERE device_id=-132$$,
        '23505', 'device_organization_id_serial_number_key');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.device SET revoked_at=registered_at + interval '1 second' WHERE device_id=-131$$,
        '23514', 'device_revocation');
    PERFORM pg_temp.expect_rejection(
        'UPDATE faceaccess.device SET is_active=false, revoked_at=registered_at WHERE device_id=-131',
        '23514', 'device_revocation');
    UPDATE faceaccess.device SET is_active=false, revoked_at=registered_at + interval '1 second' WHERE device_id=-131;

    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.access_plan SET duration_days=0 WHERE plan_id=-141',
        '23514', 'access_plan_duration');
    PERFORM pg_temp.expect_rejection($$UPDATE faceaccess.access_plan SET price=-1,currency_code='USD' WHERE plan_id=-141$$,
        '23514', 'access_plan_price');
    PERFORM pg_temp.expect_rejection($$UPDATE faceaccess.access_plan SET price='NaN',currency_code='USD' WHERE plan_id=-141$$,
        '23514', 'access_plan_price');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.access_plan SET price=1 WHERE plan_id=-141',
        '23514', 'access_plan_price_currency');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.access_plan SET deleted_at=now() WHERE plan_id=-141',
        '23514', 'access_plan_deleted_inactive');
END;
$test$;

-- Inclusive start, exclusive end. Suspended terms still occupy their interval.
INSERT INTO faceaccess.user_access_plan
    (organization_id, user_access_plan_id, user_id, plan_id, start_at, end_at, status, assigned_by, updated_at)
OVERRIDING SYSTEM VALUE
VALUES (-1,-151,-12,-141,'2026-01-01 UTC','2026-01-10 UTC','ACTIVE',-13,now()),
       (-1,-152,-12,-141,'2026-01-10 UTC','2026-01-20 UTC','SUSPENDED',NULL,now()),
       (-1,-153,-12,-141,'2026-01-20 UTC',NULL,'ACTIVE',NULL,now()),
       (-1,-154,-12,-141,'2026-01-05 UTC',NULL,'REVOKED',NULL,now()),
       (-1,-155,-12,-142,'2026-01-05 UTC',NULL,'ACTIVE',NULL,now()),
       (-1,-156,-13,-141,'2026-01-05 UTC',NULL,'ACTIVE',NULL,now()),
       (-2,-251,-22,-241,'2026-01-05 UTC',NULL,'ACTIVE',NULL,now());

INSERT INTO faceaccess.permission
    (organization_id, permission_id, user_id, plan_id, zone_id, start_at, end_at, start_time, end_time, granted_by, updated_at)
OVERRIDING SYSTEM VALUE
VALUES (-1,-161,-12,NULL,-111,'2026-01-01 UTC',NULL,'22:00','06:00',-13,now()),
       (-1,-162,NULL,-141,-111,NULL,'2026-02-01 UTC','00:00','08:00',-13,now()),
       (-2,-261,-22,NULL,-211,NULL,NULL,NULL,NULL,NULL,now());

DO $test$
BEGIN
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.user_access_plan (organization_id,user_id,plan_id,start_at,updated_at)
          VALUES (-1,-22,-141,'2026-01-01 UTC',now())$$, '23503', 'user_access_plan_user_fk');
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.user_access_plan (organization_id,user_id,plan_id,start_at,updated_at)
          VALUES (-1,-12,-241,'2026-01-01 UTC',now())$$, '23503', 'user_access_plan_plan_fk');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.user_access_plan SET assigned_by=-22 WHERE user_access_plan_id=-151',
        '23503', 'user_access_plan_actor_fk');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.user_access_plan SET end_at=start_at WHERE user_access_plan_id=-151',
        '23514', 'user_access_plan_dates');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.user_access_plan SET status='EXPIRED' WHERE user_access_plan_id=-151$$,
        '23514', 'user_access_plan_status');
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.user_access_plan (organization_id,user_id,plan_id,start_at,end_at,status,updated_at)
          VALUES (-1,-12,-141,'2026-01-11 UTC','2026-01-12 UTC','ACTIVE',now())$$,
        '23P01', 'user_access_plan_no_overlap');
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.user_access_plan (organization_id,user_id,plan_id,start_at,status,updated_at)
          VALUES (-1,-12,-141,'2027-01-01 UTC','SUSPENDED',now())$$,
        '23P01', 'user_access_plan_no_overlap');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.user_access_plan SET status='ACTIVE' WHERE user_access_plan_id=-154$$,
        '23P01', 'user_access_plan_no_overlap');
    PERFORM pg_temp.expect_rejection(
        'UPDATE faceaccess.user_access_plan SET plan_id=-142 WHERE user_access_plan_id=-151',
        '23514', 'immutable_identity');
    PERFORM pg_temp.expect_rejection('DELETE FROM faceaccess.access_plan WHERE plan_id=-142',
        '23503', 'user_access_plan_plan_fk');

    PERFORM pg_temp.expect_rejection(
        'INSERT INTO faceaccess.permission (organization_id,zone_id,updated_at) VALUES (-1,-111,now())',
        '23514', 'permission_scope_xor');
    PERFORM pg_temp.expect_rejection(
        'INSERT INTO faceaccess.permission (organization_id,user_id,plan_id,zone_id,updated_at)
         VALUES (-1,-12,-141,-111,now())', '23514', 'permission_scope_xor');
    PERFORM pg_temp.expect_rejection(
        'INSERT INTO faceaccess.permission (organization_id,user_id,zone_id,updated_at) VALUES (-1,-22,-111,now())',
        '23503', 'permission_user_fk');
    PERFORM pg_temp.expect_rejection(
        'INSERT INTO faceaccess.permission (organization_id,plan_id,zone_id,updated_at) VALUES (-1,-241,-111,now())',
        '23503', 'permission_plan_fk');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.permission SET zone_id=-211 WHERE permission_id=-161',
        '23503', 'permission_zone_fk');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.permission SET granted_by=-22 WHERE permission_id=-161',
        '23503', 'permission_actor_fk');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.permission SET end_at=start_at WHERE permission_id=-161',
        '23514', 'permission_dates');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.permission SET end_time=NULL WHERE permission_id=-161',
        '23514', 'permission_daily_times');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.permission SET end_time=start_time WHERE permission_id=-161',
        '23514', 'permission_daily_times');
    PERFORM pg_temp.expect_rejection($$UPDATE faceaccess.permission SET end_time='24:00' WHERE permission_id=-161$$,
        '23514', 'permission_daily_times');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.permission SET user_id=-13 WHERE permission_id=-161',
        '23514', 'immutable_identity');
    UPDATE faceaccess.permission SET zone_id=-112 WHERE permission_id=-161;

    DELETE FROM faceaccess.app_user WHERE organization_id=-1 AND user_id=-13;
    IF NOT EXISTS (
        SELECT FROM faceaccess.user_access_plan WHERE organization_id=-1 AND user_access_plan_id=-151 AND assigned_by IS NULL
    ) OR NOT EXISTS (
        SELECT FROM faceaccess.permission WHERE organization_id=-1 AND permission_id=-162 AND granted_by IS NULL
    ) THEN
        RAISE EXCEPTION 'Actor deletion did not clear only the attribution column';
    END IF;
    DELETE FROM faceaccess.app_user WHERE organization_id=-1 AND user_id=-12;
    IF EXISTS (SELECT FROM faceaccess.user_access_plan WHERE organization_id=-1)
       OR EXISTS (SELECT FROM faceaccess.permission WHERE permission_id=-161)
       OR NOT EXISTS (SELECT FROM faceaccess.permission WHERE permission_id=-162)
       OR NOT EXISTS (SELECT FROM faceaccess.user_access_plan WHERE organization_id=-2 AND user_access_plan_id=-251)
       OR NOT EXISTS (SELECT FROM faceaccess.permission WHERE organization_id=-2 AND permission_id=-261) THEN
        RAISE EXCEPTION 'Entitlement cascade deleted or preserved the wrong records';
    END IF;
    PERFORM pg_temp.expect_rejection('DELETE FROM faceaccess.access_plan WHERE plan_id=-141',
        '23503', 'permission_plan_fk');
END;
$test$;

ROLLBACK;
\echo Migration 0003 facilities, tenant FKs, entitlement windows, ACLs and overlap checks passed.
