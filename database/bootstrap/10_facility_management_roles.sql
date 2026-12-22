-- Scoped facility administration on an authorized target.
\ir _check_target.sql
BEGIN;
SET LOCAL search_path = pg_catalog;
CREATE ROLE faceaccess_facility_admin NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE faceaccess_facility_admin_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT faceaccess_facility_admin_owner TO faceaccess_owner WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;
GRANT CONNECT ON DATABASE :"faceaccess_database" TO faceaccess_facility_admin;
COMMIT;
