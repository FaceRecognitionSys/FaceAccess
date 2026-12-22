-- Bootstrap login-only service and routine-owner roles on an authorized target.
\ir _check_target.sql
BEGIN;
SET LOCAL search_path = pg_catalog;
DO $roles$
DECLARE
    kind text;
BEGIN
    FOREACH kind IN ARRAY ARRAY['password', 'mfa', 'session'] LOOP
        EXECUTE format('CREATE ROLE %I NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
                       'faceaccess_login_' || kind);
        EXECUTE format('CREATE ROLE %I NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
                       'faceaccess_login_' || kind || '_owner');
        EXECUTE format('GRANT %I TO faceaccess_owner WITH ADMIN FALSE, INHERIT FALSE, SET TRUE',
                       'faceaccess_login_' || kind || '_owner');
    END LOOP;
END;
$roles$;
GRANT CONNECT ON DATABASE :"faceaccess_database"
    TO faceaccess_login_password, faceaccess_login_mfa, faceaccess_login_session;
COMMIT;
