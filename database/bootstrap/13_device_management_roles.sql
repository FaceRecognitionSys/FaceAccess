-- Isolated device administration and mutually authenticated identity workers.
\ir _check_target.sql
BEGIN;
SET LOCAL search_path = pg_catalog;
CREATE ROLE faceaccess_device_admin NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE faceaccess_device_admin_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT faceaccess_device_admin_owner TO faceaccess_owner WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;
GRANT CONNECT ON DATABASE :"faceaccess_database" TO faceaccess_device_admin;
CREATE ROLE faceaccess_device_identity NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE faceaccess_device_identity_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT faceaccess_device_identity_owner TO faceaccess_owner WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;
GRANT CONNECT ON DATABASE :"faceaccess_database" TO faceaccess_device_identity;
COMMIT;
