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

## Migration 0002 integration test

From the repository root on Windows, run with PowerShell 7.2+ and PostgreSQL 17+ binaries with the pinned extensions available.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin'
```

The harness starts a disposable cluster on an unused loopback port with generated SCRAM credentials. It verifies the server's data directory and port before writes. It runs the bootstrap and privileged extension provisioning, then invokes the runner twice as a migration login using the manifest prefix through `0002`. This prefix keeps the test usable when later migrations are enabled. The fixture in [tenant_identity_and_sessions.sql](tenant_identity_and_sessions.sql) runs transactionally. The harness stops the temporary server and removes its data and credentials.

**Verified on PostgreSQL 17.12 on 2026-12-21.** The seven table contracts, primary keys, tenant query indexes and restricted service privileges passed. The fixture rejected cross-tenant references through roles, capabilities, credentials, sessions and refresh tokens. It also checked credential shapes, partial uniqueness, token digest length and global uniqueness, session time bounds, immutable ownership, and deletion cascades. A rerun preserved the two history records, including checksums and application timestamps. Authentication behavior, credential verification and production RLS policies remain separate implementation work.

## Migration 0003 integration test

To run both fixtures and verify all 14 application tables on Windows, use the same disposable-cluster harness with the next prefix:

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 3
```

**Passed on an isolated PostgreSQL 17.12 cluster on 2026-12-21.** The harness applied and reran the prefix through `0002`, ran its identity fixture, applied `0003`, and reran the new prefix without changing any history row. The [facilities and entitlements fixture](facilities_and_entitlements.sql) verified the exact 14-table set, new columns and keys, tenant-leading indexes, service ACLs, cross-tenant foreign-key failures, immutable ownership, attribution cleanup and delete actions. It also exercised device and plan checks, the permission XOR, midnight and overnight windows, and subscription exclusion for active and suspended terms. Adjacent terms, revoked terms and overlapping terms under a distinct plan or user were accepted. Both fixtures rolled back. The temporary cluster and its credentials were removed.

## Migration 0004 integration test

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 4
```

**Passed on isolated PostgreSQL 17.12 on 2026-12-21.** The harness applied and reran the prefixes through `0002`, `0003` and `0004`, verified each fixture, and preserved the version, checksum and timestamp of every history row. The [migration 0004 fixture](biometrics_access_and_audit.sql) checked the exact 20-table set, new primary keys and private ACLs, binary template shape, active-consent uniqueness, same-subject and same-point keys, cross-tenant proof rejection, and immutable identities. It confirmed that erasing proof, actor and subject rows detached only the nullable references, and that purging an access log or gate command preserved the dependent history. Test data was rolled back. The cluster was stopped and removed with its generated credentials. No running FaceAccess database was used.

## Later migration tests

| Area | Planned checks |
|---|---|
| Migration lifecycle | Apply in order on an empty database, verify 23 application tables and required extensions, verify the runner skips applied versions, rehearse failure and recovery. |
| Tenant boundaries | Deny cross-tenant inserts and reads, missing-context operations and pooled context leakage. Exercise restricted bootstrap paths under real runtime roles. |
| Entitlements and deletion | Verify permission XOR, nullable checks, interval overlap, time boundaries, composite FK actions and preserved historical records. |
| Authorization concurrency | Verify refresh replay and concurrent consent withdrawal, credential reset or role revocation against command dispatch. |
| Notifications | Verify source mapping, timestamps, idempotency, opt-out, lease fencing and deduplicated receipts. |

See the [migration plan](../../database/MigrationPlan.md) and [schema acceptance criteria](../../docs/DatabaseSchema.md).

## Migration 0005 integration test

Run the complete schema suite against a new loopback-only cluster on Windows:

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 5
```

**Passed on isolated PostgreSQL 17.12 on 2026-12-21.** The suite verified exactly 23 application tables, unchanged version history on each rerun, and restricted runtime ACLs. The [notification fixture](notifications.sql) exercised both channels and disabled preferences, consent revision snapshots, cross-tenant foreign keys, event-source mismatches, lease and retry state, provider message and receipt deduplication, opt-out cancellation fixtures, retained history after source and recipient deletion, and receipt cascade on job purge. The cluster and temporary credentials were removed. Live provider calls, worker consent checks and production RLS policies were outside the database fixture.

## Migration 0006 integration test

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 6
```

**Passed on isolated PostgreSQL 17.12 on 2026-12-21.** The full suite verified unchanged history on reruns and [forced RLS and ACLs on all 23 application tables](row_security_catalog.sql). Five authenticated non-superuser service logins [tested role and object restrictions](row_security_service.sql), including denied role switches, DDL, sequence access, helper execution and table access even with tenant settings supplied.

A separate authenticated non-superuser exercised the migrated tenant predicates using narrow [fixture-only grants](row_security_fixture.sql) and permissive policies on `location` in the temporary cluster. The [probe](row_security_probe.sql) verified accepted same-tenant reads and writes, rejected cross-tenant inserts, and confirmed that cross-tenant updates reached zero rows. It also verified denial for missing, malformed and overflowing context, stale session settings after connection reuse, both commit and rollback cleanup, and refusal to disable RLS. Audit rows remained inaccessible with a fixture SELECT grant and no permissive policy. The test cluster and generated credentials were removed. Future routines need separate authorization tests.

## Migration 0007 integration test

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 7
```

**Passed on isolated PostgreSQL 17.12 on 2026-12-21.** The complete suite applied all seven migrations and reran each prefix, preserving migration history. The extra privileged bootstrap created the dedicated routine owner. The [provisioning fixture](provisioning_fixture.sql) verified routine ownership, PUBLIC denial, limited caller and definer privileges and installed a test-only failure trigger on the final audit insert.

| Scenario | Observed result |
|---|---|
| Successful onboarding | An authenticated provisioning login created exactly one organization, four protected roles, 14 capability bindings, one inactive initial administrator and one correlated success audit. No credential, session or refresh token was created. |
| Duplicate and invalid inputs | A duplicate normalized slug failed its unique constraint and an invalid slug was rejected. |
| Unauthorized callers | Runtime, authentication, notification and retention logins could not execute the routine. The provisioning login could neither assume its definer nor read application tables or execute the context initializer. |
| Atomic rollback | A synthetic failure on the final audit insert rejected the call. No extra organization, roles, grants, administrator or audit row persisted. |
| Tenant isolation | A request carrying an existing tenant context was rejected. Both existing synthetic tenants remained intact; the 0006 non-superuser RLS probes also passed. |
| Cleanup | The isolated server stopped and its temporary data and credentials were removed. The existing PostgreSQL service remained running. |

The tests exercise the database routine and role boundary. Platform MFA, secure credential enrollment, onboarding recovery and complete application delegation policies require later implementation and verification.

## Migration 0008 integration test

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 8
```

**Passed on isolated PostgreSQL 17.12 on 2026-12-21.** The full suite ran the earlier prefix tests before applying 0008, preserving all eight version/checksum/timestamp history records on rerun. This includes a genuine 0007 provisioning receipt created before the upgrade. The new bootstrap creates the two separate routine owners before migration application.

| Scenario | Observed result |
|---|---|
| Catalog/ACLs | Exactly 23 application tables retained forced RLS. Separate non-login definers owned the approval and enrollment routines with column-level privileges. PUBLIC execution, direct service table access, definer role assumption, account activation and unauthorized routine invocation were denied. |
| Provenance and tenant isolation | The provisioning service generated five new, explicitly bound provisioning receipts. One pre-upgrade 0007 identity also enrolled successfully. Cross-tenant user IDs, unrelated original provisioning requests, wrong approval UUIDs and requests with preexisting tenant context were rejected. Both original RLS fixture tenants were preserved. |
| Approval and replay | Missing, superseded, expired and duplicate approval IDs were rejected. A reused approval UUID across tenants failed its unique constraint. Prior successful enrollment could neither be repeated nor reapproved. A user with an existing revoked credential was denied. |
| Hash storage | Synthetic canonical Argon2id v19 PHC-shaped values were accepted. NULL, plaintext, incorrect variant, weak or excessive parameters, trailing whitespace and noncanonical base64 were rejected. Exactly three new active PASSWORD credential rows persisted with the expected synthetic values. |
| Concurrent requests | Two authenticated connections used the same valid approval. The harness observed the first transaction holding the tenant lock while the second waited on an advisory lock. After commit, the second request was rejected and exactly one credential and success audit persisted for that subject. |
| Atomicity | A test-only trigger failed the final success-audit insert after the credential write. Retry succeeded, proving no credential or consumed approval survived the failure. An explicit outer rollback followed by retry also succeeded. A stale REPEATABLE READ transaction was rejected. |
| Audit integrity and MFA boundary | An authenticated probe with test-only generic audit INSERT privileges could not forge reserved onboarding actions. All six provisioned identities remained inactive, with no MFA factors, recovery codes, sessions or refresh tokens and unchanged role/capability counts. Audit receipts contained only the prescribed correlation metadata. |
| Cleanup | The server stopped and the disposable data directory and generated login credentials were removed. The existing FaceAccess database was outside the connection path. |

The [catalog fixture](enrollment_fixture.sql), [approval tests](enrollment_authorize.sql), [authentication tests](enrollment_authentication.sql), concurrent [first](enrollment_race_first.sql) and [second](enrollment_race_second.sql) clients and [final assertions](enrollment_assertions.sql) are reusable on the disposable cluster. The PHC values are synthetic format fixtures. Password-library hashing/verification, external identity-challenge consumption, production operator/MFA proof, activation and recovery still require application implementation and tests.
