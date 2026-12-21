# FaceAccess database setup

The repository contains a [versioned migration runner](Invoke-Migrations.ps1), a [migration plan](MigrationPlan.md), [role bootstrap scripts](bootstrap/) and a [database test plan](../tests/database/README.md). The [privilege matrix](PrivilegeMatrix.md) documents the restricted service ACLs and reviewed routine grants.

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

## Provision and run migrations

1. In the authorized **bootstrap superuser** connection profile, provision the pinned extensions. The script can be rerun on a matching installation. It aborts on version or schema drift and rolls back any new installations from that run.

   ```powershell
   psql -X -v faceaccess_database=faceaccess_example -f database/bootstrap/03_provision_extensions.sql
   ```

2. Before applying `0007`, run the dedicated routine-owner bootstrap once per cluster as the bootstrap superuser, after the database privilege bootstrap. Role collisions abort the transaction. For an upgrade, verify the role and membership in the privilege matrix before retrying a deployment.

   ```powershell
   psql -X -v faceaccess_database=faceaccess_example -f database/bootstrap/04_provisioning_routine_owner.sql
   ```

3. Switch to the distinct **migration login** connection profile. That login needs CONNECT through `faceaccess_migration` and a SET path through it to `faceaccess_owner`, per the [privilege matrix](PrivilegeMatrix.md). Run with PowerShell 7 and PostgreSQL 17+ client tools. If `psql` is off PATH, pass its executable path with `-Psql`.

   ```powershell
   pwsh -NoProfile -File database/Invoke-Migrations.ps1 -Database faceaccess_example
   ```

   Align the connection profile host and port with the intended target. `-Database` selects the database explicitly. The runner uses noninteractive authentication and rejects a superuser session. `0001` verifies `vector` 1.0.0 and `btree_gist` 1.7 in `public`. The migration login does not install extensions.

Only files listed in [manifest.json](migrations/manifest.json) execute. The runner holds a database-local transaction advisory lock shared with extension provisioning. It verifies the recorded version, filename and SHA-256 checksum prefix, applies pending SQL and records history in `faceaccess.schema_migrations` under the schema owner. Any failure rolls back the whole pending batch and its history writes. A rerun with an unchanged, fully applied manifest has no pending work. On suspected drift, reconcile against the deployed revision before retrying. Treat migration SQL as reviewed owner-level code. Keep it transactional, with schema-qualified objects and no transaction control or psql meta-commands. [PostgreSQL advisory locks](https://www.postgresql.org/docs/17/explicit-locking.html#ADVISORY-LOCKS) · [Extension installation](https://www.postgresql.org/docs/17/sql-createextension.html)

`0002` creates the seven tenant identity and session tables. The migration leaves service schema, table, sequence and routine privileges closed. The [reusable integration suite](../tests/database/README.md#migration-0002-integration-test) covers this migration on an isolated cluster.

`0003` adds the seven facilities and entitlement tables. PostgreSQL rejects overlaps between non-revoked terms for the same tenant, user and plan. Adjacent half-open terms are permitted and a null end is unbounded. Permission ownership is either a user or a plan. Overnight schedules are allowed. The authorization service remains responsible for interpreting hours in the location's time zone and evaluating current access. See the [isolated test results](../tests/database/README.md#migration-0003-integration-test). [PostgreSQL range constraints](https://www.postgresql.org/docs/17/rangetypes.html#RANGETYPES-CONSTRAINT)

`0004` adds six biometric and history tables. Templates use required nonempty binary ciphertext storage, a key reference and version metadata. The application must encrypt and authenticate the envelope, evaluate current consent, verify a command's proof against its subject and revalidate authorization at dispatch. The database enforces same-tenant, same-subject consent and same-point references, and preserves history by clearing only the nullable references being erased. [Isolated test results](../tests/database/README.md#migration-0004-integration-test)

`0005` completes the 23 application tables with channel preferences, delivery jobs and provider receipts. Each channel has its own consent per event. Jobs retain the enqueue-time revision, and the worker must recheck current consent and contact eligibility before sending. The schema enforces tenant and source relationships, timestamps, delivery and retry metadata, and deduplication. Active jobs must be cancelled before their recipients or sources are purged. Provider integration and service grants remain pending. [Isolated test results](../tests/database/README.md#migration-0005-integration-test)

`0006` enables and forces RLS on all 23 tables. Its restrictive tenant policy filters rows for reads and checks writes. The private context initializer binds a validated tenant ID to the current primary-database transaction. The policy rejects missing, malformed, out-of-range and stale context. Only separately reviewed later migrations can introduce operation-specific permissive policies and expose business routines. [Non-superuser isolation tests](../tests/database/README.md#migration-0006-integration-test)

## Organization provisioning (0007)

Only the provisioning service login may execute the reviewed onboarding routine. Use a parameterized call in a fresh, dedicated transaction after authenticating and authorizing the platform operator (including production administrative MFA) and assigning a request UUID.

```sql
SELECT organization_id, administrator_user_id
FROM faceaccess_api.provision_organization(
    $1::text, $2::text, $3::text, $4::text, $5::text, $6::text, $7::uuid
);
```

Bind organization name, slug, address, administrator first name, last name, username and request UUID in that order. The routine trims input, lowercases the slug and username, requires nonempty bounded identity fields and validates a slug composed of ASCII letters/digits with optional separating hyphens. A duplicate normalized slug fails with a unique-constraint violation. The caller must reconcile a lost commit response through an authorized platform workflow before retrying. On any failure, the entire onboarding write is rolled back; identity sequences may have gaps.

The routine creates one organization, four protected system roles and their initial grants. Administrator receives all 13 approved capability codes. Receptionist/Operator initially receives only `view_access_logs`; Authorized User and Visitor receive no administrative capabilities. Further operator delegation remains subject to O11. The administrator identity starts inactive, with no credential, session or refresh token. The authentication service must perform independently authorized credential/MFA enrollment and activation in later migrations. A successful onboarding audit records the request UUID and database login. The provisioning service must correlate that request with the verified platform operator and record failures in its protected operational audit path.

The routine preallocates the organization ID before initializing tenant context, so every insert is covered by the restrictive RLS boundary. The provisioning role can execute only this named API operation. Other business routines and production onboarding procedures remain pending. See the [privilege matrix](PrivilegeMatrix.md#effective-provisioning-privileges-after-0007) and [isolated integration results](../tests/database/README.md#migration-0007-integration-test).
