-- Execute only against the disposable migration 0004 cluster.
\set ON_ERROR_STOP on
DO $guard$
BEGIN
    IF current_database() <> 'faceaccess_role_test' THEN
        RAISE EXCEPTION 'Migration 0004 tests require the disposable faceaccess_role_test database';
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
       IS DISTINCT FROM ARRAY[1, 2, 3, 4] THEN
        RAISE EXCEPTION 'Expected only migrations 0001 through 0004';
    END IF;
    IF (SELECT array_agg(tablename::text COLLATE "C" ORDER BY tablename::text COLLATE "C")
        FROM pg_tables WHERE schemaname = 'faceaccess' AND tablename <> 'schema_migrations')
        IS DISTINCT FROM ARRAY[
            'access_log', 'access_plan', 'access_point', 'app_user', 'audit_log', 'auth_refresh_token',
            'auth_session', 'biometric_consent', 'device', 'face_data', 'gate_command', 'gate_event',
            'location', 'organization', 'permission', 'role', 'role_capability', 'user_access_plan', 'user_credential', 'zone'
        ] THEN
        RAISE EXCEPTION 'Expected exactly 20 application tables';
    END IF;

    FOR expected IN
        SELECT * FROM (VALUES
            ('biometric_consent', 'consent_id', 'organization_id,consent_id,user_id,policy_version,policy_document_hash,purpose,collection_method,granted_at,expires_at,withdrawn_at,withdrawal_reason,recorded_by'),
            ('face_data', 'face_data_id', 'organization_id,face_data_id,user_id,consent_id,embedding_encrypted,encryption_key_ref,encryption_version,model_name,model_version,embedding_dimension,template_revision,quality_score,registered_at,updated_at,is_active'),
            ('access_log', 'access_log_id', 'organization_id,access_log_id,user_id,access_point_id,device_id,request_id,occurred_at,recorded_at,location_time_zone,result,reason_code,authentication_method,liveness_result,user_anonymized_at'),
            ('gate_command', 'gate_command_id', 'organization_id,gate_command_id,access_point_id,device_id,access_log_id,face_data_id,biometric_consent_id,face_template_revision,password_credential_id,operator_session_id,requested_by,command_id,command_type,source,reason_code,status,requested_at,expires_at,acknowledged_at,completed_at'),
            ('gate_event', 'gate_event_id', 'organization_id,gate_event_id,access_point_id,device_id,gate_command_id,event_id,event_type,severity,occurred_at,recorded_at,error_code'),
            ('audit_log', 'audit_log_id', 'organization_id,audit_log_id,actor_user_id,actor_type,action,target_type,target_id,outcome,occurred_at,request_id,ip_address,metadata')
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
    IF NOT EXISTS (
        SELECT FROM pg_attribute WHERE attrelid = 'faceaccess.face_data'::regclass
            AND attname = 'embedding_encrypted' AND atttypid = 'bytea'::regtype AND attnotnull
    ) THEN
        RAISE EXCEPTION 'Expected required binary ciphertext storage';
    END IF;
END;
$test$;

INSERT INTO faceaccess.organization (organization_id,name,slug,address,updated_at) OVERRIDING SYSTEM VALUE
VALUES (-1,'Fixture A','fixture-a','Synthetic',now()), (-2,'Fixture B','fixture-b','Synthetic',now());
INSERT INTO faceaccess.role (organization_id,role_id,name) OVERRIDING SYSTEM VALUE
VALUES (-1,-10,'Fixture role'), (-2,-20,'Fixture role');
INSERT INTO faceaccess.app_user (organization_id,user_id,role_id,first_name,last_name,username,updated_at)
OVERRIDING SYSTEM VALUE
VALUES (-1,-11,-10,'Test','Subject','subject',now()), (-1,-12,-10,'Test','Operator','operator',now()),
       (-2,-21,-20,'Test','Subject','subject',now());
INSERT INTO faceaccess.location (organization_id,location_id,name,address,time_zone,updated_at) OVERRIDING SYSTEM VALUE
VALUES (-1,-30,'Facility','Synthetic','Asia/Beirut',now()), (-2,-40,'Facility','Synthetic','UTC',now());
INSERT INTO faceaccess.zone (organization_id,zone_id,location_id,name,updated_at) OVERRIDING SYSTEM VALUE
VALUES (-1,-31,-30,'Zone',now()), (-2,-41,-40,'Zone',now());
INSERT INTO faceaccess.access_point (organization_id,access_point_id,zone_id,name,type,updated_at) OVERRIDING SYSTEM VALUE
VALUES (-1,-32,-31,'Main gate','GATE',now()), (-1,-33,-31,'Other gate','GATE',now()),
       (-2,-42,-41,'Main gate','GATE',now());
INSERT INTO faceaccess.device (organization_id,device_id,access_point_id,name,device_type) OVERRIDING SYSTEM VALUE
VALUES (-1,-34,-32,'Controller','GATE_CONTROLLER'), (-1,-35,-33,'Other controller','GATE_CONTROLLER'),
       (-2,-43,-42,'Controller','GATE_CONTROLLER');
INSERT INTO faceaccess.user_credential (organization_id,credential_id,user_id,credential_type,secret_hash)
OVERRIDING SYSTEM VALUE
VALUES (-1,-51,-11,'PASSWORD','synthetic-verifier'), (-2,-61,-21,'PASSWORD','synthetic-verifier');
INSERT INTO faceaccess.auth_session
    (organization_id,session_id,user_id,expires_at,last_seen_at,idle_expires_at,authentication_method)
OVERRIDING SYSTEM VALUE
VALUES (-1,-52,-12,now()+interval '1 hour',now(),now()+interval '30 minutes','PASSWORD'),
       (-2,-62,-21,now()+interval '1 hour',now(),now()+interval '30 minutes','PASSWORD');

INSERT INTO faceaccess.biometric_consent
    (organization_id,consent_id,user_id,policy_version,policy_document_hash,purpose,collection_method,recorded_by)
OVERRIDING SYSTEM VALUE
VALUES (-1,-101,-11,'test-v1',decode(repeat('11',32),'hex'),'entry','fixture',-12),
       (-1,-102,-12,'test-v1',decode(repeat('11',32),'hex'),'entry','fixture',NULL),
       (-2,-201,-21,'test-v1',decode(repeat('11',32),'hex'),'entry','fixture',NULL);
-- Synthetic bytes exercise storage constraints only. No real biometric is used.
INSERT INTO faceaccess.face_data
    (organization_id,face_data_id,user_id,consent_id,embedding_encrypted,encryption_key_ref,
     encryption_version,model_name,model_version,embedding_dimension,updated_at)
OVERRIDING SYSTEM VALUE
VALUES (-1,-111,-11,-101,decode('0102','hex'),'fixture-key',1,'SFace','test',128,now()),
       (-2,-211,-21,-201,decode('0102','hex'),'fixture-key',1,'SFace','test',128,now());

DO $test$
BEGIN
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.biometric_consent
          (organization_id,user_id,policy_version,policy_document_hash,purpose,collection_method)
          VALUES (-1,-11,'test-v2',decode(repeat('22',32),'hex'),'entry','fixture')$$,
        '23505', 'biometric_consent_one_open_idx');
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.biometric_consent
          (organization_id,user_id,policy_version,policy_document_hash,purpose,collection_method)
          VALUES (-1,-21,'test-v1',decode(repeat('22',32),'hex'),'entry','fixture')$$,
        '23503', 'biometric_consent_user_fk');
    PERFORM pg_temp.expect_rejection(
        'UPDATE faceaccess.biometric_consent SET expires_at=granted_at WHERE consent_id=-101',
        '23514', 'biometric_consent_dates');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.biometric_consent SET withdrawal_reason='fixture' WHERE consent_id=-101$$,
        '23514', 'biometric_consent_withdrawal_reason');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.biometric_consent SET policy_document_hash=decode('11','hex') WHERE consent_id=-101$$,
        '23514', 'biometric_consent_hash_length');
    PERFORM pg_temp.expect_rejection(
        'UPDATE faceaccess.biometric_consent SET user_id=NULL WHERE consent_id=-101',
        '23514', 'biometric_consent_anonymous_closed');
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.face_data
          (organization_id,user_id,consent_id,embedding_encrypted,encryption_key_ref,
           encryption_version,model_name,model_version,embedding_dimension,updated_at)
          VALUES (-1,-11,-102,decode('0102','hex'),'fixture-key',1,'SFace','test',128,now())$$,
        '23503', 'face_data_consent_fk');
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.face_data
          (organization_id,user_id,consent_id,embedding_encrypted,encryption_key_ref,
           encryption_version,model_name,model_version,embedding_dimension,updated_at)
          VALUES (-1,-11,-201,decode('0102','hex'),'fixture-key',1,'SFace','test',128,now())$$,
        '23503', 'face_data_consent_fk');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.face_data SET embedding_encrypted=decode('','hex') WHERE face_data_id=-111$$,
        '23514', 'face_data_ciphertext');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.face_data SET template_revision=0 WHERE face_data_id=-111',
        '23514', 'face_data_versions');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.face_data SET updated_at=registered_at-interval '1 second' WHERE face_data_id=-111$$,
        '23514', 'face_data_dates');
    PERFORM pg_temp.expect_rejection('DELETE FROM faceaccess.biometric_consent WHERE consent_id=-101',
        '23503', 'face_data_consent_fk');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.face_data SET consent_id=-102 WHERE face_data_id=-111',
        '23514', 'immutable_identity');
END;
$test$;

INSERT INTO faceaccess.access_log
    (organization_id,access_log_id,user_id,access_point_id,device_id,request_id,occurred_at,location_time_zone,
     result,reason_code,authentication_method,liveness_result)
OVERRIDING SYSTEM VALUE
VALUES (-1,-121,-11,-32,-34,'00000000-0000-0000-0000-000000000121',now(),'Asia/Beirut','GRANTED',NULL,'FACE','PASSED'),
       (-1,-122,NULL,-33,-35,'00000000-0000-0000-0000-000000000122',now(),'Asia/Beirut','DENIED','unknown','NONE','NOT_APPLICABLE'),
       (-1,-123,-11,-32,-34,'00000000-0000-0000-0000-000000000123',now(),'Asia/Beirut','GRANTED',NULL,'PASSWORD','NOT_APPLICABLE'),
       (-2,-221,-21,-42,-43,'00000000-0000-0000-0000-000000000121',now(),'UTC','GRANTED',NULL,'FACE','PASSED');
INSERT INTO faceaccess.gate_command
    (organization_id,gate_command_id,access_point_id,device_id,access_log_id,face_data_id,biometric_consent_id,
     face_template_revision,password_credential_id,operator_session_id,requested_by,command_id,command_type,
     source,reason_code,expires_at)
OVERRIDING SYSTEM VALUE
VALUES (-1,-131,-32,-34,-121,-111,-101,1,NULL,NULL,NULL,'00000000-0000-0000-0000-000000000131','OPEN','AUTOMATIC',NULL,now()+interval '5 seconds'),
       (-1,-132,-32,-34,-123,NULL,NULL,NULL,-51,NULL,NULL,'00000000-0000-0000-0000-000000000132','OPEN','AUTOMATIC',NULL,now()+interval '5 seconds'),
       (-1,-133,-32,-34,NULL,NULL,NULL,NULL,NULL,-52,-12,'00000000-0000-0000-0000-000000000133','STOP','MANUAL','fixture',now()+interval '5 seconds');
INSERT INTO faceaccess.gate_event
    (organization_id,gate_event_id,access_point_id,device_id,gate_command_id,event_id,event_type,severity,occurred_at)
OVERRIDING SYSTEM VALUE
VALUES (-1,-141,-32,-34,-131,'00000000-0000-0000-0000-000000000141','GATE_OPENED','INFO',now());
INSERT INTO faceaccess.audit_log (organization_id,audit_log_id,actor_user_id,actor_type,action,target_type,target_id,outcome)
OVERRIDING SYSTEM VALUE
VALUES (-1,-151,-12,'USER','fixture_action','fixture_target',-999,'SUCCESS');

DO $test$
BEGIN
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.access_log
          (organization_id,access_point_id,device_id,request_id,occurred_at,location_time_zone,result,
           authentication_method,liveness_result)
          VALUES (-1,-32,-35,'00000000-0000-0000-0000-000000000124',now(),'Asia/Beirut','GRANTED','FACE','PASSED')$$,
        '23503', 'access_log_device_point_fk');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.access_log SET liveness_result='FAILED' WHERE access_log_id=-121$$,
        '23514', 'access_log_liveness');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.access_log SET liveness_result='PASSED' WHERE access_log_id=-123$$,
        '23514', 'access_log_liveness');
    PERFORM pg_temp.expect_rejection(
        'UPDATE faceaccess.access_log SET reason_code=NULL WHERE access_log_id=-122',
        '23514', 'access_log_denial_reason');
    PERFORM pg_temp.expect_rejection(
        'UPDATE faceaccess.access_log SET user_anonymized_at=now() WHERE access_log_id=-121',
        '23514', 'access_log_anonymized_user');
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.gate_command
          (organization_id,access_point_id,device_id,command_id,command_type,source,expires_at)
          VALUES (-1,-32,-43,'00000000-0000-0000-0000-000000000134','STOP','MANUAL',now()+interval '5 seconds')$$,
        '23503', 'gate_command_device_point_fk');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.gate_command SET access_log_id=-122 WHERE gate_command_id=-131',
        '23503', 'gate_command_log_point_fk');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.gate_command SET face_data_id=-211 WHERE gate_command_id=-131',
        '23503', 'gate_command_face_data_fk');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.gate_command SET biometric_consent_id=-201 WHERE gate_command_id=-131',
        '23503', 'gate_command_consent_fk');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.gate_command SET password_credential_id=-61 WHERE gate_command_id=-132',
        '23503', 'gate_command_password_fk');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.gate_command SET operator_session_id=-62 WHERE gate_command_id=-133',
        '23503', 'gate_command_session_fk');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.gate_command SET face_template_revision=0 WHERE gate_command_id=-131',
        '23514', 'gate_command_face_revision');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.gate_command SET expires_at=requested_at WHERE gate_command_id=-131',
        '23514', 'gate_command_dates');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.gate_command SET acknowledged_at=requested_at+interval '2 seconds',
          completed_at=requested_at+interval '1 second' WHERE gate_command_id=-131$$, '23514', 'gate_command_dates');
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.gate_event
          (organization_id,access_point_id,device_id,gate_command_id,event_id,event_type,severity,occurred_at)
          VALUES (-1,-33,-35,-131,'00000000-0000-0000-0000-000000000142','GATE_OPENED','INFO',now())$$,
        '23503', 'gate_event_command_point_fk');
    PERFORM pg_temp.expect_rejection('UPDATE faceaccess.gate_event SET access_point_id=-33 WHERE gate_event_id=-141',
        '23514', 'immutable_identity');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.audit_log SET metadata='[]'::jsonb WHERE audit_log_id=-151$$,
        '23514', 'audit_log_metadata_object');
    PERFORM pg_temp.expect_rejection('DELETE FROM faceaccess.device WHERE device_id=-35',
        '23503', 'access_log_device_point_fk');
END;
$test$;

-- Close consent and cancel pending work. Assert the FK actions separately from
-- the application workflow that will coordinate them and redact metadata.
UPDATE faceaccess.gate_command SET status='CANCELLED', face_template_revision=NULL WHERE organization_id=-1;
UPDATE faceaccess.biometric_consent SET withdrawn_at=granted_at WHERE consent_id=-101;
DELETE FROM faceaccess.face_data WHERE face_data_id=-111;
DELETE FROM faceaccess.biometric_consent WHERE consent_id=-101;
DELETE FROM faceaccess.app_user WHERE organization_id=-1 AND user_id=-11;
UPDATE faceaccess.access_log SET user_anonymized_at=now() WHERE access_log_id=-121;
UPDATE faceaccess.biometric_consent SET withdrawn_at=granted_at WHERE consent_id=-102;
DELETE FROM faceaccess.app_user WHERE organization_id=-1 AND user_id=-12;

DO $test$
BEGIN
    IF NOT EXISTS (SELECT FROM faceaccess.gate_command WHERE gate_command_id=-131 AND organization_id=-1
        AND access_point_id=-32 AND access_log_id=-121 AND face_data_id IS NULL AND biometric_consent_id IS NULL)
       OR NOT EXISTS (SELECT FROM faceaccess.gate_command WHERE gate_command_id=-132 AND organization_id=-1
        AND access_point_id=-32 AND password_credential_id IS NULL)
       OR NOT EXISTS (SELECT FROM faceaccess.gate_command WHERE gate_command_id=-133 AND organization_id=-1
        AND access_point_id=-32 AND operator_session_id IS NULL AND requested_by IS NULL)
       OR NOT EXISTS (SELECT FROM faceaccess.access_log WHERE access_log_id=-121 AND organization_id=-1
        AND access_point_id=-32 AND user_id IS NULL AND user_anonymized_at IS NOT NULL)
       OR NOT EXISTS (SELECT FROM faceaccess.biometric_consent WHERE consent_id=-102 AND organization_id=-1
        AND user_id IS NULL AND withdrawn_at IS NOT NULL)
       OR NOT EXISTS (SELECT FROM faceaccess.audit_log WHERE audit_log_id=-151 AND organization_id=-1
        AND actor_user_id IS NULL AND target_id=-999 AND metadata='{}'::jsonb)
       OR NOT EXISTS (SELECT FROM faceaccess.face_data WHERE face_data_id=-211 AND organization_id=-2) THEN
        RAISE EXCEPTION 'Proof, actor or subject deletion affected the wrong historical rows';
    END IF;
END;
$test$;

DELETE FROM faceaccess.access_log WHERE access_log_id=-121;
DO $test$
BEGIN
    IF NOT EXISTS (SELECT FROM faceaccess.gate_command WHERE gate_command_id=-131 AND organization_id=-1
        AND access_point_id=-32 AND access_log_id IS NULL) THEN
        RAISE EXCEPTION 'Purging the access log did not preserve the gate command and point';
    END IF;
END;
$test$;
DELETE FROM faceaccess.gate_command WHERE gate_command_id=-131;
DO $test$
BEGIN
    IF NOT EXISTS (SELECT FROM faceaccess.gate_event WHERE gate_event_id=-141 AND organization_id=-1
        AND access_point_id=-32 AND device_id=-34 AND gate_command_id IS NULL) THEN
        RAISE EXCEPTION 'Purging the gate command did not preserve the event and point';
    END IF;
END;
$test$;

ROLLBACK;
\echo Migration 0004 ciphertext, consent, command proofs, history and privilege checks passed.
