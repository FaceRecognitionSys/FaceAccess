# Database verification plan

Use a disposable PostgreSQL cluster and synthetic records. Production databases and real credentials or biometric records are outside the test scope.

## Bootstrap integration test

Prepare a dedicated database named `faceaccess_role_test` in a disposable cluster and select it in the test libpq service profile. Connect as the authorized test cluster superuser. Execute each command only after the previous one succeeds.

```powershell
psql -X -v faceaccess_database=faceaccess_role_test -f database/bootstrap/01_create_roles.sql
psql -X -v faceaccess_database=faceaccess_role_test -f database/bootstrap/02_database_privileges.sql
psql -X -f tests/database/role_bootstrap.sql
```

The test checks the seven role attributes, ownership and membership, database and schema ACLs, default privileges on new objects, and forced RLS using a synthetic fixture. Its fixtures and test-only grants are rolled back. The bootstrap itself persists in the disposable cluster. The cluster must be isolated since roles are cluster-wide.

### Verified run

On 2026-12-21, both bootstrap scripts and `role_bootstrap.sql` passed against PostgreSQL 17.12 on loopback port 4286. The disposable server used a separate temporary data directory and SCRAM authentication. The connected server's port and data directory were checked before running any database writes.

| Check | Observed result |
|---|---|
| Roles and ownership | All seven role attributes matched the bootstrap. The migration role could assume the owner without inheriting ownership or receiving ADMIN. The five service roles lacked peer memberships and owned no relations or schemas. |
| Restricted privileges | Service roles had CONNECT without database CREATE, TEMP or grant option. Schema access was closed, and new fixture objects conferred no table, column, sequence, routine or type privileges to service roles or PUBLIC. |
| Forced RLS | The fixture owner was subject to RLS. An acting runtime role with fixture-only grants saw no rows for blank or invalid context. It saw only its tenant's row with valid context, could insert for its own tenant, and received an insufficient-privilege error for a cross-tenant insert. |
| Isolation and cleanup | The test rolled back and a catalog query found zero fixture relations left in the application schemas. The test server stopped, its temporary files and credentials were removed, and the existing PostgreSQL service remained running. |

No SQL fixes were needed. Feature-specific RLS and routine tests require the actual migrations.

## Migration runner integration results

The 2026-12-21 run used a fresh PostgreSQL 17.12 cluster on loopback port 58719, verified the connected data directory before writes, and used separate temporary bootstrap and migration credentials.

| Scenario | Observed result |
|---|---|
| Bootstrap and role fixture | Both bootstrap scripts and the existing role/RLS test passed. |
| Missing extensions | `0001` failed before provisioning. The newly created history table rolled back. |
| Privileged provisioning and rerun | Installed `vector` 1.0.0 and `btree_gist` 1.7. Repeating provisioning succeeded with both versions unchanged. |
| First migration and safe rerun | The migration login applied only `0001`. One version and checksum were recorded. An unchanged rerun reported no pending migrations. Runtime had no history privileges and no application tables were created. |
| Checksum drift | A comment edit in a temporary copy of an applied migration was rejected. |
| SQL error and transaction escape | A temporary next migration created a table then divided by zero. Neither its table nor history row persisted. Replacing the error with an explicit COMMIT was also rejected and rolled back. |
| Parallel runners | Two processes ran against a temporary manifest with one pending fixture. One applied it and the other reported no pending work. The fixture and exactly one history row persisted in the isolated database. |
| Cleanup | Shutdown was verified and temporary files and credentials were removed. The existing PostgreSQL service was still running. |

The additional migration fixtures were tested from a scratch copy and are outside the repository manifest. Tests against all 23 application tables await their migrations.

## Later migration tests

| Area | Planned checks |
|---|---|
| Migration lifecycle | Apply in order on an empty database, verify 23 application tables and required extensions, verify the runner skips applied versions, rehearse failure and recovery. |
| Tenant boundaries | Deny cross-tenant inserts and reads, missing-context operations and pooled context leakage. Exercise restricted bootstrap paths under real runtime roles. |
| Entitlements and deletion | Verify permission XOR, nullable checks, interval overlap, time boundaries, composite FK actions and preserved historical records. |
| Authorization concurrency | Verify refresh replay and concurrent consent withdrawal, credential reset or role revocation against command dispatch. |
| Notifications | Verify source mapping, timestamps, idempotency, opt-out, lease fencing and deduplicated receipts. |

See the [migration plan](../../database/MigrationPlan.md) and [schema acceptance criteria](../../docs/DatabaseSchema.md).
