# FaceAccess database setup

The repository contains a [migration plan](MigrationPlan.md), comment-only numbered migration files and a [database test plan](../tests/database/README.md). Schema implementation and database changes are a later step.

## Read-only verification

Use the installed PostgreSQL 17 client tools from PATH or their local installation directory. Set the intended connection target outside the repository through an approved libpq service profile or local connection settings. Supply authentication through an approved local password file or the interactive prompt. Do not paste passwords or credential-bearing URLs into commands, files, screenshots or reports.

```powershell
psql --version
pg_isready -q
$LASTEXITCODE
psql -X -v ON_ERROR_STOP=1 -c "BEGIN READ ONLY; SHOW server_version; SELECT name, default_version, installed_version FROM pg_available_extensions WHERE name IN ('vector', 'btree_gist') ORDER BY name; ROLLBACK;"
```

Confirm the connection target before running the checks. A readiness result of zero confirms that a server accepts connections. The catalog query confirms the server version and extension availability for the connected instance. A null `installed_version` means the extension has not been activated in that database. The query does not install or enable extensions. [PostgreSQL readiness probe](https://www.postgresql.org/docs/17/app-pg-isready.html) · [Extension availability catalog](https://www.postgresql.org/docs/17/view-pg-available-extensions.html)

## Verification in this workspace

- The local PostgreSQL 17 service was running, the client reported **17.12**, and the readiness probe returned zero.
- The local PostgreSQL installation contains control files, libraries and installation scripts for `vector` (1.0.0 script) and `btree_gist` (1.2 script). These are filesystem observations.
- The authenticated catalog connection was unavailable with existing noninteractive authentication. The current server version and activation of either extension in the intended database still require catalog verification.
