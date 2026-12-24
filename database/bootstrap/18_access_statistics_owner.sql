-- Isolated aggregate routine owner. Step 56 reuses the Step 55 reader login.
\ir _check_target.sql
BEGIN;
SET LOCAL search_path=pg_catalog;
CREATE ROLE faceaccess_access_statistics_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT faceaccess_access_statistics_owner TO faceaccess_owner WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;
COMMIT;
