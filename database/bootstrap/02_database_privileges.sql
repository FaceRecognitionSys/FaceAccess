-- For a dedicated FaceAccess database only. This changes the database's PUBLIC ACL.
-- Run once per database after 01_create_roles.sql and before granting login memberships.
\ir _check_target.sql

BEGIN;
SET LOCAL search_path = pg_catalog;

-- Fail closed if the bootstrap roles have been altered or attached to other roles.
DO $check$
DECLARE
    role_names constant name[] := ARRAY[
        'faceaccess_owner', 'faceaccess_migration', 'faceaccess_runtime',
        'faceaccess_authentication', 'faceaccess_provisioning',
        'faceaccess_notification', 'faceaccess_retention'
    ]::name[];
BEGIN
    IF (SELECT count(*) FROM pg_roles WHERE rolname = ANY(role_names)) <> 7
       OR EXISTS (
           SELECT 1 FROM pg_roles
           WHERE rolname = ANY(role_names)
             AND (rolcanlogin OR rolinherit OR rolsuper OR rolcreatedb
                  OR rolcreaterole OR rolreplication OR rolbypassrls)
       ) THEN
        RAISE EXCEPTION 'FaceAccess bootstrap roles are missing or have unexpected attributes';
    END IF;

    IF current_database() IN (
        SELECT d.datname
        FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba
        WHERE r.rolname = ANY(role_names)
    ) THEN
        RAISE EXCEPTION 'The target database must have a separate administrative owner';
    END IF;

    IF (SELECT count(*)
        FROM pg_auth_members m
        JOIN pg_roles parent ON parent.oid = m.roleid
        JOIN pg_roles member ON member.oid = m.member
        WHERE parent.rolname = ANY(role_names) OR member.rolname = ANY(role_names)) <> 1
       OR NOT EXISTS (
           SELECT 1 FROM pg_auth_members m
           JOIN pg_roles parent ON parent.oid = m.roleid
           JOIN pg_roles member ON member.oid = m.member
           WHERE parent.rolname = 'faceaccess_owner'
             AND member.rolname = 'faceaccess_migration'
             AND m.set_option AND NOT m.inherit_option AND NOT m.admin_option
       ) THEN
        RAISE EXCEPTION 'FaceAccess bootstrap role memberships differ from the migration-only ownership policy';
    END IF;
END;
$check$;

REVOKE ALL PRIVILEGES ON DATABASE :"faceaccess_database" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"faceaccess_database" TO faceaccess_migration,
    faceaccess_runtime, faceaccess_authentication, faceaccess_provisioning,
    faceaccess_notification, faceaccess_retention;

CREATE SCHEMA faceaccess AUTHORIZATION faceaccess_owner;
CREATE SCHEMA faceaccess_api AUTHORIZATION faceaccess_owner;
REVOKE ALL PRIVILEGES ON SCHEMA public, faceaccess, faceaccess_api FROM PUBLIC;
-- Existing extensions may be installed in public. Only trusted DDL needs access now.
GRANT USAGE ON SCHEMA public TO faceaccess_owner;

-- PostgreSQL grants PUBLIC execution of new functions by default.
-- Revoke at the creator level, since a schema-scoped revoke cannot undo that default.
ALTER DEFAULT PRIVILEGES FOR ROLE faceaccess_owner
    REVOKE EXECUTE ON ROUTINES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE faceaccess_owner
    REVOKE USAGE ON TYPES FROM PUBLIC;

-- Application schema USAGE and named routine EXECUTE belong to migration 0006.
-- No service receives table, column, sequence or routine privileges at bootstrap.
COMMIT;
