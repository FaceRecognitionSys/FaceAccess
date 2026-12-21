-- Run once per cluster after the database privilege bootstrap, before 0008.
\ir _check_target.sql

BEGIN;
SET LOCAL search_path = pg_catalog;

CREATE ROLE faceaccess_enrollment_approval_owner
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE faceaccess_enrollment_owner
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

GRANT faceaccess_enrollment_approval_owner, faceaccess_enrollment_owner TO faceaccess_owner
    WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;

COMMIT;
