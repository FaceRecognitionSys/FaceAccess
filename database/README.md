# FaceAccess database setup

The repository contains a [migration plan](MigrationPlan.md), comment-only numbered migration files, [role bootstrap scripts](bootstrap/) and a [database test plan](../tests/database/README.md). The [privilege matrix](PrivilegeMatrix.md) documents the bootstrap ACLs and the service routine allowlist for migration `0006`.

## Read-only verification

Use the installed PostgreSQL 17 client tools from PATH or their local installation directory. Set the intended connection target outside the repository through an approved libpq service profile or local connection settings. Supply authentication through an approved local password file or the interactive prompt. Do not paste passwords or credential-bearing URLs into commands, files, screenshots or reports.

```powershell
psql --version
pg_isready -q
$LASTEXITCODE
psql -X -v ON_ERROR_STOP=1 -c "BEGIN READ ONLY; SHOW server_version; SELECT name, default_version, installed_version FROM pg_available_extensions WHERE name IN ('vector', 'btree_gist') ORDER BY name; ROLLBACK;"
```

Confirm the connection target before running the checks. A readiness result of zero confirms that a server accepts connections. The catalog query confirms the server version and extension availability for the connected instance. A null `installed_version` means the extension has not been activated in that database. The query does not install or enable extensions. [PostgreSQL readiness probe](https://www.postgresql.org/docs/17/app-pg-isready.html) · [Extension availability catalog](https://www.postgresql.org/docs/17/view-pg-available-extensions.html)

## Verified extension baseline

- The earlier local readiness check found the PostgreSQL 17 service accepting connections and the client reported **17.12**.
- The verified catalog results supplied for the target database show **`vector` 1.0.0 installed** and **`btree_gist` 1.7 available, not enabled**. The root installation script name observed in the earlier filesystem check did not establish the available catalog version.

## Bootstrap procedure for a future authorized run

Use a newly prepared, dedicated PostgreSQL 17+ FaceAccess database with a separate administrative database owner. The database bootstrap revokes PUBLIC CONNECT and TEMPORARY and removes PUBLIC access to the `public` schema. Review these changes before running on an existing instance. Run the bootstrap using an authorized cluster superuser to avoid the automatic administrative membership that PostgreSQL grants to a non-superuser role creator. Keep that identity separate from migrations and application traffic. Hold application login provisioning until both scripts succeed.

Configure an approved libpq service profile for the intended database and connect as its authorized bootstrap administrator. Replace the example database value below with the actual name. The scripts check it against the connected database and reject system databases.

```powershell
psql -X -v faceaccess_database=faceaccess_example -f database/bootstrap/01_create_roles.sql
# Check that the first invocation succeeded before proceeding.
psql -X -v faceaccess_database=faceaccess_example -f database/bootstrap/02_database_privileges.sql
```

Run the first script once per cluster. Role name collisions abort its transaction. Run the second once per target database before adding login memberships. A failed second script rolls back its database changes, leaving the separately committed cluster roles available for an authorized retry. The second script intentionally rejects existing FaceAccess schemas and unexpected role memberships. Both scripts passed on a [disposable PostgreSQL 17.12 cluster](../tests/database/README.md#verified-run). Extension provisioning, login identities, production RLS policies and named grants remain deployment work.
