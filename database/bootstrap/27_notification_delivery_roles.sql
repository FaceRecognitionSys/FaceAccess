-- Isolated transport queue and authenticated receipt service.
\ir _check_target.sql
BEGIN;
DO $roles$
DECLARE service text;
BEGIN
    FOREACH service IN ARRAY ARRAY['faceaccess_notify_delivery','faceaccess_notify_receipts'] LOOP
        EXECUTE format('CREATE ROLE %I NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',service);
        EXECUTE format('CREATE ROLE %I NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',service||'_owner');
        EXECUTE format('GRANT %I TO faceaccess_owner WITH ADMIN FALSE, INHERIT FALSE, SET TRUE',service||'_owner');
    END LOOP;
END;
$roles$;
GRANT CONNECT ON DATABASE :"faceaccess_database" TO faceaccess_notify_delivery,faceaccess_notify_receipts;
COMMIT;
