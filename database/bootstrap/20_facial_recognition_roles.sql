-- Isolated biometric candidate reader. Custody has no database login.
\ir _check_target.sql
BEGIN;
SET LOCAL search_path=pg_catalog;
CREATE ROLE faceaccess_recognition_reader NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE faceaccess_recognition_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT faceaccess_recognition_owner TO faceaccess_owner WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;
GRANT CONNECT ON DATABASE :"faceaccess_database" TO faceaccess_recognition_reader;
COMMIT;
