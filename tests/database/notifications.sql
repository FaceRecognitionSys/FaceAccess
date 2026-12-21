\set ON_ERROR_STOP on
DO $guard$
BEGIN
    IF current_database() <> 'faceaccess_role_test' THEN
        RAISE EXCEPTION 'Migration 0005 tests require the disposable faceaccess_role_test database';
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
       IS DISTINCT FROM ARRAY[1,2,3,4,5]
       OR (SELECT array_agg(tablename::text COLLATE "C" ORDER BY tablename::text COLLATE "C")
           FROM pg_tables WHERE schemaname='faceaccess' AND tablename <> 'schema_migrations')
       IS DISTINCT FROM ARRAY[
          'access_log','access_plan','access_point','app_user','audit_log','auth_refresh_token','auth_session',
          'biometric_consent','device','face_data','gate_command','gate_event','location','notification',
          'notification_delivery_event','notification_preference','organization','permission','role',
          'role_capability','user_access_plan','user_credential','zone'
       ] THEN
        RAISE EXCEPTION 'Expected the 23 application tables and five applied migrations';
    END IF;
    FOR expected IN SELECT * FROM (VALUES
        ('notification_preference','preference_id',
            'organization_id,preference_id,user_id,channel,event_type,is_enabled,opt_in_at,opt_out_at,consent_revision,policy_version,updated_at'),
        ('notification','notification_id',
            'organization_id,notification_id,user_id,user_access_plan_id,access_log_id,gate_event_id,channel,event_type,template_key,consent_revision,event_at,status,created_at,sent_at,delivered_at,cancelled_at,provider_route,provider_message_id,attempt_count,next_attempt_at,claimed_until,claim_id,idempotency_key,last_error_code'),
        ('notification_delivery_event','delivery_event_id',
            'organization_id,delivery_event_id,notification_id,channel,provider_route,provider_event_key,delivery_status,occurred_at,received_at,error_code')
    ) AS e(table_name,id_column,columns)
    LOOP
        table_id := to_regclass(format('faceaccess.%I',expected.table_name));
        IF (SELECT string_agg(attname::text,',' ORDER BY attnum) FROM pg_attribute
            WHERE attrelid=table_id AND attnum>0 AND NOT attisdropped) IS DISTINCT FROM expected.columns
           OR (SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid=table_id AND contype='p')
              IS DISTINCT FROM format('PRIMARY KEY (organization_id, %I)',expected.id_column)
           OR NOT EXISTS (SELECT FROM pg_class WHERE oid=table_id AND relowner='faceaccess_owner'::regrole) THEN
            RAISE EXCEPTION 'Incorrect columns, primary key or owner on %',expected.table_name;
        END IF;
        FOREACH service_role IN ARRAY ARRAY[
            'public','faceaccess_runtime','faceaccess_authentication','faceaccess_provisioning',
            'faceaccess_notification','faceaccess_retention'
        ]::name[] LOOP
            IF has_schema_privilege(service_role,'faceaccess','USAGE, CREATE')
               OR has_any_column_privilege(service_role,table_id,'SELECT, INSERT, UPDATE, REFERENCES')
               OR has_table_privilege(service_role,table_id,'DELETE, TRUNCATE, TRIGGER, MAINTAIN')
               OR has_sequence_privilege(service_role,pg_get_serial_sequence(
                   format('faceaccess.%I',expected.table_name),expected.id_column),'SELECT, USAGE, UPDATE') THEN
                RAISE EXCEPTION 'Unexpected access on % for %',expected.table_name,service_role;
            END IF;
        END LOOP;
    END LOOP;
END;
$test$;

INSERT INTO faceaccess.organization (organization_id,name,slug,address,updated_at) OVERRIDING SYSTEM VALUE
VALUES (-1,'Fixture A','fixture-a','Synthetic',now()),(-2,'Fixture B','fixture-b','Synthetic',now());
INSERT INTO faceaccess.role (organization_id,role_id,name) OVERRIDING SYSTEM VALUE
VALUES (-1,-10,'Fixture role'),(-2,-20,'Fixture role');
INSERT INTO faceaccess.app_user (organization_id,user_id,role_id,first_name,last_name,username,updated_at)
OVERRIDING SYSTEM VALUE
VALUES (-1,-11,-10,'Test','Recipient','recipient',now()),(-1,-12,-10,'Test','Opted out','opted-out',now()),
       (-2,-21,-20,'Test','Recipient','recipient',now());
INSERT INTO faceaccess.location (organization_id,location_id,name,address,time_zone,updated_at) OVERRIDING SYSTEM VALUE
VALUES (-1,-30,'Facility','Synthetic','UTC',now()),(-2,-40,'Facility','Synthetic','UTC',now());
INSERT INTO faceaccess.zone (organization_id,zone_id,location_id,name,updated_at) OVERRIDING SYSTEM VALUE
VALUES (-1,-31,-30,'Zone',now()),(-2,-41,-40,'Zone',now());
INSERT INTO faceaccess.access_point (organization_id,access_point_id,zone_id,name,type,updated_at) OVERRIDING SYSTEM VALUE
VALUES (-1,-32,-31,'Gate','GATE',now()),(-2,-42,-41,'Gate','GATE',now());
INSERT INTO faceaccess.access_log
    (organization_id,access_log_id,user_id,access_point_id,request_id,occurred_at,location_time_zone,result,authentication_method,liveness_result)
OVERRIDING SYSTEM VALUE
VALUES (-1,-33,-11,-32,'00000000-0000-0000-0000-000000000033',now(),'UTC','GRANTED','PASSWORD','NOT_APPLICABLE'),
       (-2,-43,-21,-42,'00000000-0000-0000-0000-000000000043',now(),'UTC','GRANTED','PASSWORD','NOT_APPLICABLE');
INSERT INTO faceaccess.access_plan (organization_id,plan_id,name,updated_at) OVERRIDING SYSTEM VALUE
VALUES (-1,-50,'Fixture plan',now());
INSERT INTO faceaccess.user_access_plan (organization_id,user_access_plan_id,user_id,plan_id,start_at,end_at,updated_at)
OVERRIDING SYSTEM VALUE
VALUES (-1,-51,-11,-50,now(),now()+interval '30 days',now());
INSERT INTO faceaccess.gate_event (organization_id,gate_event_id,access_point_id,event_id,event_type,severity,occurred_at)
OVERRIDING SYSTEM VALUE
VALUES (-1,-52,-32,'00000000-0000-0000-0000-000000000052','GATE_FAULT','WARNING',now());

-- Two independent channel rows permit both channels. Default-disabled rows permit neither.
INSERT INTO faceaccess.notification_preference
    (organization_id,user_id,channel,event_type,is_enabled,opt_in_at,consent_revision,policy_version,updated_at)
VALUES (-1,-11,'EMAIL','ACCESS_GRANTED',true,now(),1,'fixture-v1',now()),
       (-1,-11,'WHATSAPP','ACCESS_GRANTED',true,now(),1,'fixture-v1',now()),
       (-1,-11,'EMAIL','SUBSCRIPTION_EXPIRING',true,now(),1,'fixture-v1',now()),
       (-1,-11,'WHATSAPP','GATE_FAULT',true,now(),1,'fixture-v1',now()),
       (-2,-21,'EMAIL','ACCESS_GRANTED',true,now(),1,'fixture-v1',now());
INSERT INTO faceaccess.notification_preference (organization_id,user_id,channel,event_type,updated_at)
VALUES (-1,-12,'EMAIL','ACCESS_GRANTED',now()),(-1,-12,'WHATSAPP','ACCESS_GRANTED',now());

INSERT INTO faceaccess.notification
    (organization_id,notification_id,user_id,user_access_plan_id,access_log_id,gate_event_id,channel,event_type,
     consent_revision,event_at,next_attempt_at,idempotency_key)
OVERRIDING SYSTEM VALUE
VALUES (-1,-101,-11,NULL,-33,NULL,'EMAIL','ACCESS_GRANTED',1,now()-interval '1 day',now(),'fixture-email'),
       (-1,-102,-11,NULL,-33,NULL,'WHATSAPP','ACCESS_GRANTED',1,now(),now(),'fixture-wa'),
       (-1,-103,-11,-51,NULL,NULL,'EMAIL','SUBSCRIPTION_EXPIRING',1,now()+interval '30 days',now(),'fixture-plan'),
       (-1,-104,-11,NULL,NULL,-52,'WHATSAPP','GATE_FAULT',1,now(),now(),'fixture-fault'),
       (-2,-201,-21,NULL,-43,NULL,'EMAIL','ACCESS_GRANTED',1,now(),now(),'fixture-email');

DO $test$
BEGIN
    IF (SELECT count(*) FROM faceaccess.notification_preference WHERE user_id=-11 AND event_type='ACCESS_GRANTED' AND is_enabled) <> 2
       OR EXISTS (SELECT FROM faceaccess.notification_preference WHERE user_id=-12 AND is_enabled) THEN
        RAISE EXCEPTION 'Unexpected channel preferences';
    END IF;
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.notification_preference SET is_enabled=true WHERE user_id=-12$$,
        '23514','notification_preference_opt_in');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.notification_preference SET opt_out_at=opt_in_at WHERE user_id=-11 AND is_enabled$$,
        '23514','notification_preference_opt_in');
    PERFORM pg_temp.expect_rejection(
        'UPDATE faceaccess.notification_preference SET consent_revision=-1 WHERE user_id=-11',
        '23514','notification_preference_revision');
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.notification
          (organization_id,user_id,access_log_id,channel,event_type,consent_revision,event_at,next_attempt_at,idempotency_key)
          VALUES (-1,-11,-43,'EMAIL','ACCESS_GRANTED',1,now(),now(),'cross-tenant')$$,
        '23503','notification_access_log_fk');
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.notification
          (organization_id,user_id,access_log_id,channel,event_type,consent_revision,event_at,next_attempt_at,idempotency_key)
          VALUES (-1,-12,-33,'EMAIL','ACCESS_DENIED',1,now(),now(),'missing-preference')$$,
        '23503','notification_preference_fk');
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.notification
          (organization_id,user_id,access_log_id,channel,event_type,consent_revision,event_at,status,idempotency_key)
          VALUES (-1,-11,-33,'WHATSAPP','GATE_FAULT',1,now(),'FAILED','wrong-source')$$,
        '23514','notification_source');
    PERFORM pg_temp.expect_rejection(
        'UPDATE faceaccess.notification SET access_log_id=NULL WHERE notification_id=-101',
        '23514','notification_source');
    PERFORM pg_temp.expect_rejection(
        'UPDATE faceaccess.notification SET attempt_count=-1 WHERE notification_id=-101',
        '23514','notification_counters');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.notification SET next_attempt_at=created_at-interval '1 second' WHERE notification_id=-101$$,
        '23514','notification_retry_schedule');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.notification SET status='PROCESSING',next_attempt_at=NULL WHERE notification_id=-101$$,
        '23514','notification_claim');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.notification SET status='DELIVERED',next_attempt_at=NULL,delivered_at=now() WHERE notification_id=-101$$,
        '23514','notification_delivery_times');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.notification SET status='CANCELLED',next_attempt_at=NULL WHERE notification_id=-101$$,
        '23514','notification_delivery_times');
    PERFORM pg_temp.expect_rejection(
        'DELETE FROM faceaccess.access_log WHERE access_log_id=-33','23514','notification_source');
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.notification
          (organization_id,user_id,access_log_id,channel,event_type,consent_revision,event_at,next_attempt_at,idempotency_key)
          VALUES (-1,-11,-33,'EMAIL','ACCESS_GRANTED',1,now(),now(),'fixture-email')$$,
        '23505','notification_organization_id_idempotency_key_key');
END;
$test$;

UPDATE faceaccess.notification SET status='PROCESSING', next_attempt_at=NULL,
    claim_id='00000000-0000-0000-0000-000000000001', claimed_until=now()+interval '1 minute', attempt_count=1
WHERE notification_id=-101;
UPDATE faceaccess.notification SET status='RETRY', claimed_until=NULL, claim_id=NULL,
    next_attempt_at=now()+interval '1 minute', last_error_code='fixture-timeout' WHERE notification_id=-101;
UPDATE faceaccess.notification SET status='SENT', next_attempt_at=NULL, sent_at=now(),
    provider_route='fixture-route',provider_message_id='fixture-message' WHERE notification_id=-101;

INSERT INTO faceaccess.notification_delivery_event
    (organization_id,notification_id,channel,provider_route,provider_event_key,delivery_status,occurred_at)
VALUES (-1,-101,'EMAIL','fixture-route','fixture-callback','DELIVERED',now()-interval '1 minute');
UPDATE faceaccess.notification SET status='DELIVERED', delivered_at=now() WHERE notification_id=-101;

DO $test$
BEGIN
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.notification SET provider_route='fixture-route',provider_message_id='fixture-message'
          WHERE notification_id=-201$$,'23505','notification_provider_message_idx');
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.notification_delivery_event
          (organization_id,notification_id,channel,provider_route,provider_event_key,delivery_status)
          VALUES (-1,-101,'EMAIL','fixture-route','fixture-callback','DELIVERED')$$,
        '23505','delivery_event_receipt_unique');
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.notification_delivery_event
          (organization_id,notification_id,channel,provider_route,provider_event_key,delivery_status)
          VALUES (-2,-101,'EMAIL','fixture-route','cross-tenant','DELIVERED')$$,
        '23503','delivery_event_notification_fk');
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.notification_delivery_event
          (organization_id,notification_id,channel,provider_route,provider_event_key,delivery_status)
          VALUES (-1,-101,'WHATSAPP','fixture-route','wrong-channel','DELIVERED')$$,
        '23503','delivery_event_notification_fk');
    PERFORM pg_temp.expect_rejection(
        $$INSERT INTO faceaccess.notification_delivery_event
          (organization_id,notification_id,channel,provider_route,provider_event_key,delivery_status)
          VALUES (-1,-101,'EMAIL','other-route','wrong-route','DELIVERED')$$,
        '23503','delivery_event_notification_fk');
    PERFORM pg_temp.expect_rejection(
        $$UPDATE faceaccess.notification_delivery_event SET delivery_status='PENDING' WHERE notification_id=-101$$,
        '23514','delivery_event_status');
    PERFORM pg_temp.expect_rejection(
        $$DELETE FROM faceaccess.notification_preference WHERE user_id=-11 AND channel='EMAIL' AND event_type='ACCESS_GRANTED'$$,
        '23503','notification_preference_fk');
END;
$test$;

-- Simulate the APP opt-out and retention workflow without changing the old snapshot.
UPDATE faceaccess.notification_preference
SET is_enabled=false, opt_out_at=now(), consent_revision=2 WHERE user_id=-11 AND channel='WHATSAPP';
UPDATE faceaccess.notification SET status='CANCELLED', cancelled_at=now(), next_attempt_at=NULL
WHERE organization_id=-1 AND status='PENDING';
SELECT pg_temp.expect_rejection('UPDATE faceaccess.notification SET consent_revision=2 WHERE notification_id=-102',
    '23514','immutable_identity');
DELETE FROM faceaccess.access_log WHERE access_log_id=-33;
DELETE FROM faceaccess.user_access_plan WHERE user_access_plan_id=-51;
DELETE FROM faceaccess.gate_event WHERE gate_event_id=-52;
UPDATE faceaccess.notification SET user_id=NULL WHERE organization_id=-1;
DELETE FROM faceaccess.app_user WHERE user_id=-11;

DO $test$
BEGIN
    IF (SELECT count(*) FROM faceaccess.notification WHERE organization_id=-1 AND user_id IS NULL
        AND num_nonnulls(user_access_plan_id,access_log_id,gate_event_id)=0 AND consent_revision=1) <> 4
       OR EXISTS (SELECT FROM faceaccess.notification_preference WHERE user_id=-11)
       OR NOT EXISTS (SELECT FROM faceaccess.notification_delivery_event WHERE notification_id=-101 AND organization_id=-1)
       OR NOT EXISTS (SELECT FROM faceaccess.notification WHERE notification_id=-201 AND organization_id=-2 AND status='PENDING') THEN
        RAISE EXCEPTION 'Historical cleanup changed the wrong rows or lost delivery history';
    END IF;
END;
$test$;
DELETE FROM faceaccess.notification WHERE notification_id=-101;
DO $test$
BEGIN
    IF EXISTS (SELECT FROM faceaccess.notification_delivery_event WHERE notification_id=-101) THEN
        RAISE EXCEPTION 'Delivery receipts did not follow notification purge';
    END IF;
END;
$test$;
ROLLBACK;
\echo Migration 0005 consent, sources, delivery, history and privilege checks passed.
