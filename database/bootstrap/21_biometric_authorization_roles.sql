-- Isolated facial access decision authority. Provision no production login here.
\ir _check_target.sql
BEGIN;
SET LOCAL search_path=pg_catalog;
CREATE ROLE faceaccess_biometric_authorization NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE faceaccess_biometric_authorization_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT faceaccess_biometric_authorization_owner TO faceaccess_owner WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;
GRANT CONNECT ON DATABASE :"faceaccess_database" TO faceaccess_biometric_authorization;
COMMIT;
