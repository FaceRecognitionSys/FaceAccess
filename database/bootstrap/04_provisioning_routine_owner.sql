-- Run once per cluster after the database privilege bootstrap, before 0007.
\ir _check_target.sql

BEGIN;
SET LOCAL search_path = pg_catalog;

CREATE ROLE faceaccess_provisioning_owner
    NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

-- The trusted migration owner needs SET authority to transfer routine ownership.
-- The provisioning service never receives membership in the routine owner.
GRANT faceaccess_provisioning_owner TO faceaccess_owner
    WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;

COMMIT;
