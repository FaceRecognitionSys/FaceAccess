\set ON_ERROR_STOP on

\if :{?faceaccess_database}
SELECT pg_catalog.current_database() = :'faceaccess_database'
       AND pg_catalog.current_database() NOT IN ('postgres', 'template0', 'template1')
       AND pg_catalog.current_setting('server_version_num')::integer >= 170000
       AND EXISTS (
           SELECT 1 FROM pg_catalog.pg_roles
           WHERE rolname = CURRENT_USER AND rolsuper
       )
       AS faceaccess_target_ok
\gset
\else
\set faceaccess_target_ok false
\endif

\if :faceaccess_target_ok
\else
DO $check$
BEGIN
    RAISE EXCEPTION 'Connect as a bootstrap superuser to the dedicated PostgreSQL 17+ database and set faceaccess_database to its name';
END;
$check$;
\endif
