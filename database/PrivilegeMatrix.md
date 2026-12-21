# FaceAccess database privilege matrix

This matrix implements the bootstrap boundary from [DatabaseSchema.md §3](../docs/DatabaseSchema.md#3-tenant-aware-keys-and-row-level-security). The two [bootstrap scripts](bootstrap/) establish roles and a locked-down database namespace. Business tables, RLS policies and callable routines will be delivered in the numbered migrations.

## Effective privileges after bootstrap

| Role | Database privileges | Schema and object privileges | Role membership |
|---|---|---|---|
| `faceaccess_owner` | None granted | Owns `faceaccess` and `faceaccess_api`. Owns future application tables and sequences. Can use `public` for existing extensions during DDL. | None |
| `faceaccess_migration` | CONNECT | No direct schema or object grants. Runs application DDL with an explicit, transaction-scoped `SET LOCAL ROLE faceaccess_owner`. | Owner with SET only |
| `faceaccess_runtime` | CONNECT | No schema or object grants | None |
| `faceaccess_authentication` | CONNECT | No schema or object grants | None |
| `faceaccess_provisioning` | CONNECT | No schema or object grants | None |
| `faceaccess_notification` | CONNECT | No schema or object grants | None |
| `faceaccess_retention` | CONNECT | No schema or object grants | None |
| PUBLIC | No CONNECT, CREATE or TEMPORARY on the dedicated database | No privileges on the three named schemas. No default EXECUTE on owner-created routines or USAGE on owner-created types. | None |

All seven roles are non-login, non-superuser, non-replication and have neither CREATEDB, CREATEROLE nor BYPASSRLS. The database itself has a separate administrative owner. The five service roles never own objects, assume ownership or migration, inherit peer roles, administer membership, or receive grant options. They have no direct table, column or sequence grants, including TRUNCATE and REFERENCES. Migration identities are trusted DDL identities because the object owner can change its own RLS policies. [PostgreSQL role membership](https://www.postgresql.org/docs/17/sql-grant.html) · [PostgreSQL row security](https://www.postgresql.org/docs/17/ddl-rowsecurity.html)

## Allowlist for the security migration

Migration `0006` adds USAGE on `faceaccess_api` and EXECUTE on individually reviewed routine signatures for their designated caller only, after forced RLS is in place. Routine names and signatures are deferred until implementation. The entries below specify the maximum allowed operations. Service identities retain zero direct access to application tables and sequences.

| Caller | Allowed routine operations and underlying data | Explicit exclusions and controls |
|---|---|---|
| Runtime | Tenant-scoped management of users, facilities, devices, plan terms and permissions. Authorized role mutations via guarded routines. Record or withdraw consent, enroll or erase templates, return eligible encrypted templates to recognition. Record access decisions, commands and hardware outcomes, read authorized history/statistics, manage preferences and append audit records. | No password/MFA verifiers, refresh-token hashes, general cross-tenant lookups, unguarded role assignment, audit updates or hard purge. Protected account recovery uses the authentication path with independent authorization. |
| Authentication | Narrow active organization, session, device and refresh-token locator lookups before tenant context. Verify identity through minimal user/role and credential projections. Manage password/MFA credential lifecycle, session expiry and revocation, refresh rotation/reuse and audited recovery. | No full directory listing, general tenant queries, role/capability assignment, biometric templates, gate dispatch or notification operations. Credential mutation applies current delegation and target checks. |
| Provisioning | Create an organization and seed only its initial roles, capabilities and administrator binding in one authorized, audited onboarding operation. Hand off credential enrollment to authentication. | No credentials or ongoing user/role administration across tenants. No schema DDL or role membership management. Restrict pre-context access to the onboarding operation. |
| Notification | Lookup eligible tenants/jobs or authenticated provider route using narrow scopes. Read required event projections, current opt-in revision, recipient capability and current verified destination. Claim, revalidate, send, retry, cancel and reconcile jobs. Record normalized delivery receipts. | No raw biometrics, arbitrary contact export, opt-in changes, credentials, gate commands or operational source mutations. Verify provider signatures before lookup. |
| Retention | Tenant-scoped expiry, deletion or redaction of the eligible records and dependent references enumerated in the lifecycle policy. Revoke/close where deletion requires it, and append audit evidence. | No general reads of credential secrets, destinations or biometric ciphertext. No unbounded purge, schedule overrides, arbitrary updates, grant management or DDL. Check retention scope and legal holds in the lifecycle path. |

### Routine implementation constraints

- Provision operation-specific non-login routine owners through authorized cluster administration before applying `0006`. Keep them separate from service callers and table ownership. Split bootstrap lookup, onboarding, scheduler/webhook, protected administration and tenant-scoped data paths by trust boundary. Grant each routine owner only necessary table operations, columns and sequences with matching narrowly scoped RLS policies. No owner membership or BYPASSRLS for these identities.
- Use qualified object names and a fixed safe search path in security-definer routines. Revoke PUBLIC EXECUTE in the creating transaction for every routine, including ones created by a role other than `faceaccess_owner`. Grant named signatures explicitly. PostgreSQL applies default privileges of the creating role. [PostgreSQL default privileges](https://www.postgresql.org/docs/17/sql-alterdefaultprivileges.html)
- Apply ENABLE and FORCE ROW LEVEL SECURITY to all tenant-owned tables including `organization`. Tenant policies must fail closed on absent or invalid context and restrict reads and writes. Initialize context transaction-locally only after the trusted identity or narrow bootstrap check from the schema. A custom session setting can be changed by an SQL principal. Never treat it alone as identity proof or expose unrestricted SQL access.
- Keep caller identities separate in connection pools. Provision environment-specific principals outside this repository with only their assigned role. Service memberships inherit CONNECT and named routine privileges, with SET and ADMIN disabled. Deployers receive the migration role with INHERIT for CONNECT and explicit SET so the authorized deployment identity can assume the owner through the SET chain. Use short-lived deployment access and separate database connection controls for other databases on shared clusters.
