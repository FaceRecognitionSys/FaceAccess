-- Isolated simulator outcome authority. No production login is provisioned.
\ir _check_target.sql
BEGIN;
SET LOCAL search_path=pg_catalog;
CREATE ROLE faceaccess_gate_outcome NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE faceaccess_gate_outcome_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT faceaccess_gate_outcome_owner TO faceaccess_owner WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;
GRANT CONNECT ON DATABASE :"faceaccess_database" TO faceaccess_gate_outcome;
COMMIT;
