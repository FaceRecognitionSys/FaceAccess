-- Authorized bootstrap superuser only. Keep separate from the migration runner.
\ir _check_target.sql

BEGIN;
SET LOCAL search_path = pg_catalog;
SELECT pg_advisory_xact_lock(1748275190, 1);
CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public VERSION '1.0.0';
CREATE EXTENSION IF NOT EXISTS btree_gist WITH SCHEMA public VERSION '1.7';
-- Validate existing installations as well. Any mismatch rolls back new installs.
\ir ../migrations/0001_extensions.sql
COMMIT;
